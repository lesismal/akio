# Benchmarks

English | [简体中文](BENCHMARKS.zh-CN.md)

One campaign, run on 2026-11-15 on a quiet bare-metal host from a single commit (`10070cff`, after
the in-house replacements and the per-area performance passes: crypto CPU acceleration, deflate,
the QUIC pacer, the TLS record path, h2 and HTTP/1). Every table below comes from that campaign.
The earlier per-area before/after figures are summarised under [History](#history).

For the latest official HttpArena comparison across 9 frameworks (`akio-steal`, `akio-evloop`,
`akio-uring`, `aegon`, `viltrum`, `ntex`, `dusty`, `actix`, `fib`) and the 43/43 `/resilience`
hardening suite, see
[bench/results/httparena-2026-12-22/report.md](../bench/results/httparena-2026-12-22/report.md)
and
[resilience-report.md](../bench/results/httparena-2026-12-22/resilience-report.md).

## Host and method

- **Host**: AMD Ryzen 7 7800X3D (Zen 4, 8 cores / 16 threads, up to 5.05 GHz, AES-NI, SHA-NI,
  PCLMULQDQ, VAES, AVX-512), 61 GB RAM, Ubuntu 24.04, Linux 7.0.0-42, x86-64, no VM.
- **Toolchains**: Rust 1.100.0 (release profile of the workspace), Go 1.27.4 for fib-ref (fib at
  `42e6de6`), h2load (nghttp2) 1.59.0. Reference crates: tokio 1.54, hyper 1.12 (+ hyper-util
  `auto`), tokio-tungstenite 0.28, tokio-rustls 0.26 / rustls 0.23 with ring.
- **Quiet host**: every measurement ran under `quiet.sh run`, a wrapper that takes a lock against
  other benchmark jobs, stops the host's other services (an inference server, the remote desktop,
  a kind cluster), switches the power profile to `performance` (governor `performance`, boost
  on), runs the whole suite and restores everything afterwards. Load average before the run: 0.1.
- **Pinning**: network servers on CPUs 0–3 with 4 I/O threads (tokio: 4 workers; fib:
  `GOMAXPROCS` follows the 4-CPU affinity); the load generator on CPUs 4–7 and 12–15 with 8
  threads; CPUs 8–11 (the SMT siblings of the server's cores) idle. QUIC runs client and server
  in one process on CPUs 2–5; the in-memory and micro benchmarks run on CPU 2.
- **Rounds**: network figures are the **median of 3 rounds** of 5 s after a 1 s warm-up
  (WebSocket: 5 rounds); a round runs every case against every server in turn, each run against a
  freshly started server. Micro benchmarks: median of 3 runs of the whole program. `±` is half the
  min–max spread of the rounds as a percentage of the median; it is left out where it is ≤3%.
  The echo, WebSocket and memory rows come from a second pass an hour later with the same
  binaries: in the first pass several servers could not bind their port (see Reproducing), and the
  harness was fixed before re-running them.
- **Backends**: `akio-epoll` and `akio-uring` are the same server with `Backend::Epoll` and
  `Backend::IoUring`. QUIC/HTTP/3 has its own UDP threads (no backend choice), and UDP echo runs
  on the epoll UDP loop for both backends, so those rows have one `akio` column.
- **Servers** (the same handlers everywhere): `crates/akio/examples/bench-server.rs` (TCP/TLS/UDP
  echo) and `crates/akio-http/examples/http-bench.rs` (HTTP/1.1 + h2c + h2 over TLS, `/plaintext`,
  `/json`, WebSocket echo on `/ws`); the references in `tools/bench-ref/` (`tokio-ref`,
  `hyper-ref`, `fib-ref`; `monoio-ref` for the separate [monoio](#monoio-2026-11-21-same-run-toolsbench-refmonoio-ref) run). TLS is TLS 1.3 with an ECDSA P-256 self-signed certificate everywhere
  (akio-tls for `akio`, tokio-rustls for tokio, `fib/tls` for fib). JSON: `akio` uses a small
  hand-written serializer in the example, hyper serde_json, fib `encoding/json`.
- **Load generators**: `h2load --h1` for HTTP/1.1 (wrk is not installed on the host; pipelining
  is `-m 16`), `h2load` for HTTP/2 (prior knowledge for h2c, ALPN `h2` over TLS), the in-repo
  `tools/echo-bench` for echo (closed loop), TLS handshakes (rustls client) and memory (the
  connection holder).

### Limits

- **Loopback only**: client and server share one machine, its memory bandwidth and the kernel's
  loopback path; there is no NIC, no real latency, no packet loss. **DPDK is not measured**: the
  host has no NIC that DPDK could drive, so `akio-dpdk` appears only through its userspace TCP/IP
  stack over the in-process memory wire.
- **h2load ceiling**: with 8 threads h2load tops out around 4–5 M requests/s for HTTP/2 (HTTP/1.1
  pipelined goes higher: 7.9 M against monoio-ref, see [monoio](#monoio-2026-11-21-same-run-toolsbench-refmonoio-ref)). The h2c and h2-over-
  TLS rows of `akio` sit at that level (the server kept its 4 CPUs busy, but the client was close
  to saturated too), so they are lower bounds for `akio`.
- **Client-bound cells**: the TLS handshake rate is limited by the client (8 threads doing the
  client half of every handshake with rustls); keep-alive HTTP/1.1 is kernel-bound (one read and
  one write per request).
- The reference servers are not tuned beyond their defaults. No latency percentiles.

## Results

### HTTP/1.1 and HTTP/2 (requests/s)

HTTP/1.1: 256 connections. h2c and h2 over TLS: connections × concurrent streams.

| Case | akio-epoll | akio-uring | hyper | fib |
|---|---:|---:|---:|---:|
| HTTP/1.1 `GET /plaintext` | 729,229 | 774,202 | 650,511 | 620,200 |
| HTTP/1.1 `GET /plaintext`, pipelined ×16 | 4,289,270 | 4,400,739 | 855,912 | 3,750,364 |
| HTTP/1.1 `GET /json` | 724,779 (±4%) | 771,332 | 633,300 | 594,476 |
| h2c, 64 × 16 | 4,097,129 | 4,133,600 (±12%) | 1,031,686 | 3,231,636 |
| h2c, 16 × 128 | 5,363,059 (±4%) | 4,896,627 (±11%) | 1,361,642 | 4,006,582 |
| HTTP/2 over TLS 1.3, 64 × 16 | 3,975,030 (±7%) | 4,000,032 (±8%) | – ¹ | 3,049,105 |

¹ hyper-ref has no TLS listener.

`akio` is 1.1–1.25× hyper and fib for keep-alive HTTP/1.1, 5× hyper and 1.14–1.17× fib pipelined,
3.6–4× hyper and 1.22–1.34× fib for h2c, and 1.3× fib for HTTP/2 over TLS (within the h2load ceiling,
see Limits).

### WebSocket echo (messages/s, 256 connections, 5 rounds)

| Message | akio-epoll | akio-uring | tokio-tungstenite | fib |
|---|---:|---:|---:|---:|
| 64 B | 665,276 (±8%) | 777,098 (±8%) | 576,076 | 577,582 |
| 1 KiB | 703,772 (±6%) | 709,751 (±7%) | 564,847 (±4%) | 565,032 |

`akio` is 1.15–1.35× tokio-tungstenite and fib. Five rounds here because the `akio` columns move
by up to ±8% between rounds (the first pass of the campaign, 3 rounds, gave 633–776 k for 64 B).

### TCP, UDP and TLS echo

TCP echo (requests/s; message size × connections):

| Load | akio-epoll | akio-uring | tokio | fib |
|---|---:|---:|---:|---:|
| 64 B × 64 | 754,603 | 713,819 (±9%) | 729,335 | 481,178 |
| 64 B × 256 | 668,463 (±6%) | 799,869 (±5%) | 751,788 | 572,302 |
| 64 B × 1024 | 716,397 | 774,846 (±4%) | 613,240 | 629,617 |
| 1 KiB × 64 | 654,182 | 626,264 (±8%) | 717,015 | 474,448 |
| 1 KiB × 256 | 729,516 | 766,693 (±6%) | 728,833 | 546,375 |
| 1 KiB × 1024 | 714,955 (±4%) | 791,433 | 654,371 (±10%) | 611,613 |
| 16 KiB × 64 | 402,461 (±10%) | 418,771 (±10%) | 441,178 | 189,719 |
| 16 KiB × 256 | 399,796 (±5%) | 395,342 (±8%) | 441,920 | 241,439 |
| 16 KiB × 1024 | 436,176 | 421,909 | 364,162 (±11%) | 274,924 (±5%) |

| Case | akio-epoll | akio-uring | tokio | fib |
|---|---:|---:|---:|---:|
| UDP echo, 64 B × 64 sockets (req/s) | 993,328 (±11%) | – ¹ | 251,740 | 338,269 |
| TLS 1.3 echo, 1 KiB × 64 (req/s) | 580,041 (±11%) | 584,406 (±10%) | 597,582 | 435,730 |
| TLS 1.3 full handshakes/s (32 clients) | 26,406 | 27,423 | 27,774 (±4%) | 20,539 |

¹ UDP runs on the epoll UDP loop for both backends. The tokio UDP reference is one task looping on
`recv_from`/`send_to`, the simplest tokio server, not its best case.

The TCP rows of `akio` and tokio plateau at 0.65–0.8 M req/s from 64 to 1024 connections, which
points at the closed-loop client (8 threads) as much as at the servers: read them as "same class",
with fib behind at small and 16 KiB messages. The handshake rate is client-bound (see Limits): it
shows that akio-tls on the server side keeps up with tokio-rustls, not a server maximum (in memory,
akio-tls does 0.89–1.00× rustls' handshakes, see below).

### Memory per connection

Server RSS growth divided by the connections held open (`tools/bench/mem.sh`, 3 rounds, all within
±1% unless noted): the client opens the connections (spread over 127.0.0.1–4, so one client holds
more than 64 k), takes each through one exchange, then keeps them all idle while the server's
`VmRSS` is read. Bytes per connection, 10,000 connections unless noted. tokio's per-connection
read buffer is set to 4 KiB here (`TOKIO_REF_BUF`).

| Connection state | akio-epoll | akio-uring | tokio | hyper | fib |
|---|---:|---:|---:|---:|---:|
| idle TCP (connected only) | 603 | 603 | 5,008 | – | 280 |
| idle TCP, **100,000 connections** | 564 | 564 | 5,008 | – | 288 |
| TCP after one 64 B echo | 603 | 603 | 5,008 | – | 414 (±4%) |
| HTTP/1.1 keep-alive after one request | 937 | 936 | – | 17,447 | 1,643 |
| WebSocket after upgrade + one echo | 1,426 ³ | 1,414 ³ | 137,320 ² | – | 563 |
| TLS 1.3 after handshake + one echo | 8,192 | 8,186 | 15,124 | – | 6,815 |

² tokio-tungstenite with its default configuration keeps large per-connection read/write buffers.

³ Re-measured after a fix (median of 3 rounds, same host, same harness): this campaign's build
had 3,486 (epoll) / 3,485 (uring); see the end of History.

akio-uring allocates its provided-buffer ring (1024 × 16 KiB per I/O thread) up front: its
baseline RSS is ~69 MB against ~3.5 MB for epoll, and that is not counted per connection. 100,000
idle connections cost `akio` ~56 MB above the baseline.

### QUIC and HTTP/3 (`crates/akio-h3/examples/quic-bench.rs`, loopback, CPUs 2–5)

| Case | akio |
|---|---:|
| bulk, one stream, 2 GiB | 5,754 Mbit/s (5,749–5,785) |
| HTTP/3 GET, one connection, 64 in flight | 427,612 req/s (425,096–427,634) |
| full handshakes, 8 in flight | 6,640/s (6,618–6,640) |

No reference: the harness has no quic-go or fib QUIC server (see Not measured). During wave D
the quinn-proto build of the same program did 4.6 Gbit/s, 58 k req/s and ~6,600 handshakes/s.

**After the QUIC datapath pass** (2026-11-16, same host and pinning, `42d67dde` → after, median of
seven alternating rounds; an outside workload loaded the host during some rounds, so the ranges
are wide and the ratios are the figure to read):

| Case | before | after | after / before |
|---|---:|---:|---:|
| bulk, one stream, 2 GiB | 6,378 Mbit/s (4,083–6,428) | 16,066 Mbit/s (10,598–16,308) | 2.52 |
| HTTP/3 GET, one connection, 64 in flight | 427,901 req/s (324,321–434,382) | 443,299 req/s (335,410–444,711) | 1.04 |
| full handshakes, 8 in flight | 9,294/s (8,252–9,514) | 9,542/s (6,406–9,591) | 1.03 |

The quinn-proto build (the wave D tree with this harness) in another same-run comparison: bulk
4,613 against 15,999 Mbit/s (3.5×), HTTP/3 56,934 against 430,098 req/s (7.6×); its handshake
figure (202/s) is an artifact of the old stack under this harness and is left out. The
handshake row moved from 6,640 to ~9,300 before this pass through the P-256 and X25519 work in
akio-crypto.

**After the HTTP/3 pass** (2026-11-16, same host and pinning, `dbc7563f` → after, median of seven
alternating rounds; the HTTP/3 row is a later run on a quiet host, bulk and handshakes come from
a run with outside load in some rounds):

| Case | before | after | after / before |
|---|---:|---:|---:|
| HTTP/3 GET, one connection, 64 in flight | 429,038 req/s (407,591–451,293) | 838,721 req/s (837,994–842,671) | 1.95 |
| bulk, one stream, 2 GiB | 16,414 Mbit/s (15,536–16,573) | 17,255 Mbit/s (16,693–17,467) | 1.05 |
| full handshakes, 8 in flight | 8,452/s (8,417–8,479) | 8,513/s (8,319–8,542) | 1.01 |

Profile of the HTTP/3 case (`perf`, both ends in one process): the allocator 31.8% → 11.2% of
the samples, SipHash 7.3% → 0.1%; akio-quic and the kernel now take the larger shares (21.6% and
27.8%). The keyed hasher alone (SipHash build of the same tree against it, seven rounds): bulk
16,836 → 17,366 Mbit/s (+3%), HTTP/3 flat.

**After the HTTP/3 allocation pass** (2026-11-16, same host and pinning, quiet host, `62ea6318` →
after, median of seven alternating rounds):

| Case | before | after | after / before |
|---|---:|---:|---:|
| HTTP/3 GET, one connection, 64 in flight | 820,741 req/s (807,108–827,664) | 883,127 req/s (875,505–888,021) | 1.08 |

Allocations per request (both ends of the benchmark, counted with a counting allocator) went from
21.6 to 8.6: stream data reaches the event queue without two temporary vectors per delivery (4 per
request); small response and request heads are written into akio-quic's pooled buffers instead of
a `Vec` plus the `Arc` of its `Bytes` (4); `Context` owns its request until something needs to
share it (1); a HEADERS frame of 64 bytes or more widens its length in place instead of splicing
(1); `Headers` keeps its first two field positions inline (3). The allocator went from 10.8% to
5.7% of the profile. QPACK writes `:status`, `content-length` and the date line (encoded once a
second) without a static table search; it was ~2% of the profile each way before and is now
about the same share of a shorter request. The rest is what a request needs (its target, its
`Headers` buffer, the response body, the boxed response sink).

The akio-http changes are shared with HTTP/1.1 and HTTP/2, checked in the same quiet window
(`http-bench`, server on CPUs 0–3, h2load as in the table above, three alternating rounds; server
CPU time per request over 12 M requests is the steadier figure, since these rows sit at the
client's or the kernel's limit):

| Case | req/s before → after | after / before | server CPU per request before → after |
|---|---:|---:|---:|
| HTTP/1.1 `GET /plaintext` | 736,242 → 733,623 | 1.00 | 5,455 → 5,477 ns |
| HTTP/1.1 pipelined ×16 | 4,424,976 → 4,400,598 | 0.99 | 901 → 905 ns |
| h2c 64 × 16 | 4,328,640 → 4,297,478 | 0.99 | 925 → 926 ns |

Within run-to-run spread (an earlier window of the same code measured pipelined HTTP/1.1 at 899
against 903–908 ns). A first version kept four field positions inline: `Headers` grew from 48 to 80
bytes, and the extra copying of requests and responses cost HTTP/2 about 3% of server CPU per
request; two positions packed into the vector's niche keep it at 48 bytes.

**After the UDP owned receive buffers** (2026-11-18, ADR-024, same host and pinning, quiet host,
`ab65d376` → after, medians of alternating rounds; HTTP/3 and handshakes from five rounds, bulk
and UDP echo from a separate eleven-round run with 10-second echo runs; UDP echo is
`bench-server udp` on CPUs 0–3 with `echo-bench` 64 connections × 64 bytes on CPUs 4–11):

| Case | before | after | after / before |
|---|---:|---:|---:|
| bulk, one stream, 2 GiB | 18,637 Mbit/s (17,826–18,784) | 18,589 Mbit/s (17,397–18,649) | 1.00 |
| HTTP/3 GET, one connection, 64 in flight | 875,157 req/s (853,738–881,995) | 884,727 req/s (856,582–885,431) | 1.01 |
| full handshakes, 8 in flight | 3,926/s (3,869–3,930) | 3,924/s (3,896–3,941) | 1.00 |
| UDP echo, 64 B | 800,397 req/s (721,007–877,768) | 799,617 req/s (751,826–858,771) | 1.00 |
| UDP echo, server CPU per request (11 rounds) | 4,445 ns | 4,443 ns | 1.00 |

Datagrams now reach akio-quic in the receive slab the kernel wrote them into and are decrypted
there, so the one copy left out of the `recvmmsg` slot is gone; the UDP loop's peer table uses the
keyed multiply hasher instead of SipHash. On loopback neither shows up beyond noise: bulk was
0.98–1.005 over four runs and HTTP/3 1.001–1.011 over three. The first version cost the UDP echo
server 3.4% more CPU per request (round-robin slabs went cold in cache, and every slot was reset
after each `recvmmsg`); slots now reuse their own slab once it is free and only the slots the last
call could have written are reset. The handshake rate is lower than in the tables above because
of the host state in this window (192 failed handshakes on both sides, every run); the ratio is
the figure to read.

### TLS 1.3 in memory (`crates/akio-tls/examples/tls-bench.rs`, CPU 2)

Both ends in one thread, the same self-signed ECDSA P-256 certificate verified by the client, no
tickets; records sealed by the client and opened by the server. rustls 0.23 + ring is a
dev-dependency.

| Case | akio-tls | rustls + ring | akio / rustls |
|---|---:|---:|---:|
| full handshakes/s, X25519 | 5,027 | 5,025 | 1.00 |
| full handshakes/s, secp256r1 | 4,552 | 5,126 | 0.89 |
| full handshakes/s, X25519, RSA-2048 certificate ³ | 3,270 | 1,802 | 1.82 |
| seal + open 1 KiB, AES-128-GCM (MB/s) ⁴ | 3,168 | 1,810 | 1.75 |
| seal + open 16 KiB, AES-128-GCM ⁴ | 7,062 | 4,116 | 1.72 |
| seal + open 64 KiB, AES-128-GCM ⁴ | 6,876 | ² | – |
| seal + open 1 KiB, AES-256-GCM ⁴ | 2,906 | 1,692 | 1.72 |
| seal + open 16 KiB, AES-256-GCM ⁴ | 6,283 | 3,754 | 1.67 |
| seal + open 64 KiB, AES-256-GCM ⁴ | 6,119 | ² | – |
| seal + open 1 KiB, ChaCha20-Poly1305 ⁴ | 1,038 | 905 | 1.15 |
| seal + open 16 KiB, ChaCha20-Poly1305 ⁴ | 2,216 | 1,497 | 1.48 |
| seal + open 64 KiB, ChaCha20-Poly1305 ⁴ | 2,206 | 1,519 | 1.45 |

² rustls at 64 KiB swings between ~2,200 and ~3,900 MB/s from run to run (its receive side takes
at most 16 KiB of plaintext before it must be read out), so no ratio is given.

³ The server signs with RSA-PSS, the client verifies the certificate and that signature (the
RSA pass, the interleaved CRT halves and verification on IFMA, below); 775/s (0.43×) before the
RSA pass, 2,586/s (1.44×) before the interleaving, 3,002/s (1.67×) before verification on IFMA.

⁴ From the record zero-fill removal (below), median of five rounds alternated with the previous
code, rustls in the same runs: AES-128 1 KiB 1.62× → 1.75×, 16 KiB 1.58× → 1.72×, AES-256 16 KiB
1.54× → 1.67×, ChaCha20-Poly1305 1 KiB 1.01× → 1.08×, 16 KiB 1.43× → 1.48×. Before it, the AES-GCM
leftovers pass had taken AES-128 1 KiB from 1.51× to 1.58×. The ChaCha20-Poly1305 short-message
pass (below) then took the 1 KiB row from 1.09× to 1.15× (987 → 1,038 MB/s, same-run A/B).

Handshakes were 3,055 (X25519) and 2,306 (secp256r1) per second before the P-256 / X25519
pass (0.61× and 0.45×; History). The handshake profile is still dominated by curve arithmetic:
the P-256 doubling of the ECDH and the signature verification, then the X25519 ladder. The AES-GCM
records run on the VAES + VPCLMULQDQ + AVX-512 kernel and are sealed and opened out of place (the
AEAD reads the caller's plaintext or the received record and writes the output once; before, a
copy came first, 30% of the 16 KiB profile): 2.4× the previous release at 16–64 KiB (AES-128
2,739 → 6,603 MB/s at 16 KiB, 0.69× → 1.65× rustls + ring). ChaCha20-Poly1305 records run on the
AVX-512 ChaCha20 and IFMA Poly1305 kernels, also out of place: 0.55× → 1.42× rustls + ring at
16 KiB (below).

#### TLS extensions: handshake A/B (`tls-bench handshakes 2`, CPU 2)

record_size_limit, certificate compression and OCSP stapling (ADR-008), three rounds alternated
with `659f3c90` on the quiet host, mean full handshakes/s with default configurations (the client
sends record_size_limit; certificate compression is on for the server and off for the client):

| case | before | after | after / before |
|---|---:|---:|---:|
| X25519 | 5,438 | 5,445 | 1.00 |
| secp256r1 | 5,451 | 5,434 | 1.00 |
| X25519, RSA-2048 certificate | 3,290 | 3,295 | 1.00 |

A first run with compression on in the client too measured 0.99× in all three cases (5,426 →
5,376, 5,439 → 5,402, 3,296 → 3,262): inflating the 329-byte compressed certificate costs about
1.3 µs (2.2 µs for the RSA one), mostly akio-deflate's fixed cost per stream, which is why clients
offer compression only when asked to.

#### Shared anti-replay store and compatible version negotiation: handshake A/B

ADR-013 (2026-11-17, `46c3c9ab` → branch, alternated rounds on the quiet host through `quiet.sh`;
default configurations, so no store call and no version switch, which is the path every
connection takes). QUIC with `quic-bench` on CPUs 2–5 (seven rounds of `handshakes 5 8`, three
of `resume 300`), TLS with `tls-bench handshakes 2` on CPU 2 (three rounds):

| case | before | after | after / before |
|---|---:|---:|---:|
| QUIC full handshakes/s, 8 in flight (median) | 9,496 | 9,497 | 1.00 |
| QUIC resumed, 0-RTT: dial to answer (median of medians) | 228.4 µs | 225.5 µs | 0.99 |
| QUIC resumed, 1-RTT: dial to answer (median of medians) | 270.2 µs | 268.0 µs | 0.99 |
| TLS full handshakes/s, X25519 (mean) | 5,431 | 5,425 | 1.00 |
| TLS full handshakes/s, secp256r1 (mean) | 5,439 | 5,441 | 1.00 |
| TLS full handshakes/s, X25519, RSA-2048 certificate (mean) | 3,290 | 3,293 | 1.00 |

A server with `prefer_version` copies the client's first Initial CRYPTO data (one ClientHello,
about 300 bytes to a few KiB) once per connection; the store is called only for ClientHellos
whose early data would be accepted.

#### Asynchronous anti-replay store and rotating ticket keys: handshake A/B

ADR-062 (2026-11-21, `b22519ae` → this branch, alternating runs on the quiet host through
`quiet.sh`; default configurations, so no store is called and tickets use the fixed key: the
path every connection takes). TLS with `tls-bench handshakes 2` on CPU 2 (three rounds), QUIC
with `quic-bench` on CPUs 2–5 (`handshakes 5 8` seven rounds, `resume 300` three rounds):

| Case | Before | After | After / before |
|---|---:|---:|---:|
| TLS full handshakes/s, X25519 (mean) | 5,361 | 5,323 | 0.99 |
| TLS full handshakes/s, secp256r1 (mean) | 5,454 | 5,419 | 0.99 |
| TLS full handshakes/s, X25519, RSA-2048 certificate (mean) | 3,242 | 3,258 | 1.00 |
| QUIC full handshakes/s, 8 concurrent (median) | 3,934 | 3,922 | 1.00 |
| QUIC resumed, 0-RTT: dial to answer (median of the round medians) | 253.6 µs | 252.0 µs | 0.99 |
| QUIC resumed, 1-RTT: dial to answer (median of the round medians) | 293.7 µs | 294.8 µs | 1.00 |

The rustls column of `tls-bench`, run in the same processes, moved by as much (4,961 → 4,954
handshakes/s on average), so the TLS differences are within the host's noise. A first QUIC
handshake set of three rounds, always base first, read 0.97; seven rounds with the order
reversed read 1.00 (rounds 3,676–3,942/s for both).

### Kernel TLS (kTLS) evaluation (`crates/akio-tls/examples/ktls-bench.rs`, `tools/bench/ktls.sh`)

Question: after akio-tls finishes a handshake, should the record keys go to the Linux kernel
(`setsockopt(TCP_ULP, "tls")`, `SOL_TLS` `TLS_TX` / `TLS_RX`), so that the kernel encrypts and
decrypts records, plaintext flows on the socket and `sendfile(2)` works under TLS? **Answer: no.
On this host the kernel's software kTLS is slower than akio-tls's own record layer in every case
measured, and slowest exactly where it was supposed to win (large responses and `sendfile`).**
The offload is kept behind akio-tls's `experimental-ktls` feature for re-measuring, and is not
wired into `Tls` or the engine.

Method: one thread-per-connection HTTP/1.1-over-TLS server (`ktls-bench`) whose record layer is
either akio-tls in user space (`user`: responses sealed by akio-tls and written; the file read in
64 KiB chunks with `pread` and sealed) or the kernel (`ktls`: the same handshake by akio-tls, then
the keys handed over; responses written as plaintext; the file sent with `sendfile`). Same
binary, same handshake (TLS 1.3, X25519, ECDSA P-256, no tickets), AES-128-GCM unless noted.
Server on CPUs 0–3, `h2load --h1` with 8 threads on CPUs 4–7 and 12–15, 8 s per run after a 2 s
warm-up, 3 interleaved rounds (median shown; the rounds agreed within 1–2%), all under
`quiet.sh`. Linux 7.0, Ryzen 7 7800X3D; the kernel's AES-GCM is `generic-gcm-vaes-avx512`
(the same VAES + AVX-512 class of code as akio-crypto's), ChaCha20-Poly1305 is
`rfc7539(chacha20-lib,poly1305-generic)`. The server was CPU-bound in every case (4.0 CPU-seconds
per second), so CPU per byte is server CPU time (user + system, from `/proc`) over bytes served.

| Case (connections) | akio-tls req/s | kTLS req/s | kTLS / akio | akio-tls CPU ns/B | kTLS CPU ns/B | kTLS / akio CPU per byte |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB responses (64) | 531,393 | 439,368 | 0.83 | 6.77 | 8.55 | 1.26 |
| 16 KiB (64) | 358,494 | 233,814 | 0.65 | 0.679 | 1.042 | 1.53 |
| 256 KiB (32) | 66,057 (16.1 GB/s) | 26,415 (6.45 GB/s) | 0.40 | 0.231 | 0.577 | 2.50 |
| 10 MB file (16): `pread` + seal vs `sendfile` | 1,391 (13.0 GB/s) | 669 (6.24 GB/s) | 0.48 | 0.288 | 0.597 | 2.07 |
| 16 KiB, ChaCha20-Poly1305 (64) | 284,155 | 175,070 | 0.62 | 0.858 | 1.393 | 1.62 |
| 16 KiB, TLS 1.2 AES-128-GCM (64) | 358,377 | 242,912 | 0.68 | 0.680 | 1.003 | 1.47 |

Loopback has a 64 KiB MTU; with the client in a network namespace behind a veth pair with a
1500-byte MTU (`VETH=1`, GSO/GRO on, as with a NIC) the ratios were the same: 0.83 (1 KiB),
0.65 (16 KiB), 0.40 (256 KiB), 0.49 (file). Offloading costs 14–20 µs per connection (`TCP_ULP`
plus two `SOL_TLS` keys), against ~200 µs of CPU for a whole full handshake, both ends together
(5,027/s in `tls-bench`): a noticeable addition for short connections.

Why (perf, 10 MB file case): with kTLS, 96% of the server's samples are under `tls_sw_sendmsg`,
but the AES-GCM itself is only ~12%. The kernel pushes every 16 KiB record to TCP on its own
(`tls_push_record` → `tcp_push`: ~55% of the samples in the TCP/IP transmit path, including the
loopback receive softirq, against ~29% for user space, which hands TCP 64 KiB of records per
`write`), and it allocates and zeroes fresh pages for each record (`kernel_init_pages` ~5%). In
user space the same work is akio-crypto's GCM (22%) plus the `pread` and `write` copies (~14%
each); saving those copies does not make up for the per-record cost in the kernel. Small
responses lose less (0.83×) because the per-request work there is dominated by the syscalls and
TCP, which both modes share.

When kTLS could still pay off: a NIC with TLS offload (`tls-hw-tx-offload`, e.g. ConnectX-6 Dx;
none on this host), where the kernel hands records to the NIC unencrypted and `sendfile` really
is zero-copy; or a host whose user-space AES-GCM is much slower than the kernel's (no VAES).
Neither applies to akio-tls on x86_64 with VAES; re-measure with `tools/bench/ktls.sh` before
reconsidering.

What the experimental code covers (tests: `crates/akio-tls/tests/ktls.rs` on a kTLS kernel,
in-memory unit tests anywhere; `AKIO_INTEROP_KTLS=require tools/interop/tls/run.sh` passed 107/107
against OpenSSL 3.0.13 and Go 1.27 with akio's side offloaded): TLS 1.3 and 1.2 with AES-128-GCM,
AES-256-GCM and ChaCha20-Poly1305; the keys and sequence numbers exported after the handshake
(only when nothing is buffered); alerts, close_notify and post-handshake messages (NewSessionTicket,
KeyUpdate) through the record-type control message; TLS 1.3 KeyUpdate in both directions by
re-installing keys (Linux 6.14+; older kernels keep TLS 1.3 in user space, since a peer can rekey
at any time); fallback to user space when the `tls` module or the suite is missing. The engine
integration, `TLS_RX_EXPECT_NO_PAD` and our own KeyUpdate before the AES-GCM record limit came
later (ADR-067, next section).

### Kernel TLS in the engine (ADR-067, engine A/B)

What ADR-067 had to show: `Tls` connections are no slower by default (no `ktls` feature, or
`Ktls::Off`), and `Ktls::Hardware` costs nothing on a host without a TLS-offload NIC (this host:
igc and atlantic, `tls-hw-*: off [fixed]`; the hardware path itself is not measured here).
Same-run A/B on the quiet host (Linux 7.0, Ryzen 7 7800X3D, `quiet.sh`; before every run the
script waits until the host is under 15% busy): main at the branch point (`base`) against the
branch built without the `ktls` feature (`new`) and with it, `AKIO_KTLS=hardware` (`hw`) and
`AKIO_KTLS=software` (`sw`). Server on CPUs 0–3 (4 I/O threads), clients on 4–11; TLS 1.3,
X25519, ECDSA P-256, AES-128-GCM. Cases: echo-bench `tls` (64 connections, 1 KiB and 16 KiB
messages), full handshakes per second (echo-bench `tlshs`, 32 workers, no resumption), HTTPS
`/plaintext` (`http-bench tls`, h2load `--h1`, 64 connections). Median of 8 rounds, 5 s each,
interleaved; ratios against `base`.

| Case | backend | base | new / base | hw / base | sw / base |
|---|---|---:|---:|---:|---:|
| handshakes/s | epoll | 33,958 | 1.002 | 1.000 | 0.976 |
| handshakes/s | io_uring | 34,714 | 1.001 | 1.001 | 0.991 |
| HTTPS req/s | epoll | 526,003 | 0.995 | 0.997 | 0.774 |
| HTTPS req/s | io_uring | 527,172 | 0.998 | 1.001 | 0.777 |
| TLS echo 1 KiB req/s | epoll | 518,080 | 1.037 | 1.018 | 0.835 |
| TLS echo 1 KiB req/s | io_uring | 502,728 | 1.073 | 1.100 | 0.787 |
| TLS echo 16 KiB req/s | epoll | 242,846 | 0.990 | 1.000 | 0.872 |
| TLS echo 16 KiB req/s | io_uring | 183,268 | 0.989 | 0.959 | 1.140 |

Handshakes and HTTPS varied by 2–6% between rounds and their `new` and `hw` ratios are within
0.5% of 1: no change. The echo cases varied by 17–32% between rounds even on the quiet host
(their ratios only say that nothing moved by more than that). Two 8-round runs: the handshake
and HTTPS `base` / `new` / `hw` figures are from the second, on the final code; the `sw` column and
the echo rows from the first (each ratio against its own run's `base`; the change in between only
touches the per-connection path of `hw`). The first run found `hw` 2.1% behind on epoll handshakes, because the
connection derived the kernel's send keys (two HKDF expansions) before learning that no NIC would
take them. Now `Hardware` keeps no kernel TLS state on a host without such a NIC, as `Off`.

`sw` (software kTLS, both directions) confirms the evaluation above: 0.77x on HTTPS, 0.79–0.87x
on echo; the 16 KiB echo on io_uring came out 1.14x, within that case's noise, and is not a claim.
Per-connection cost: 1–2.5% fewer handshakes per second (attaching the ULP and installing two
directions).

Checked along: the `ktls` engine tests (both backends, 20 runs each), the kernel's counters
(`TlsTxSw` / `TlsRxSw` per connection, `TlsRxRekeyOk` / `TlsTxRekeyOk` for key updates both ways,
no `TlsDecryptError`), curl and `openssl s_client` 3.0.13 against `http-bench` with software kTLS
(TLS 1.3 and 1.2, AES-GCM and ChaCha20-Poly1305, a client KeyUpdate with update_requested
mid-connection; epoll and io_uring: 10/10) and `AKIO_INTEROP_KTLS=require tools/interop/tls/run.sh`
(175/175 against OpenSSL 3.0.13 and Go). Rerun with `tools/bench/ktls-engine.sh` (binaries of
both revisions in `BASE_DIR` / `NEW_DIR`, this one with `--features akio/ktls` in `NEWK_DIR`).

### io_uring features evaluation (`tools/bench/uring-eval.sh`, engine A/B)

Measured 2026-11-16. Question (DEV-PLAN M2): should the io_uring backend use registered files, `SEND_ZC`, `MSG_RING`
wake-ups or ring-based sends? Rule: adopt only with a clear same-run gain of at least 3% and no
regression elsewhere. **Answer: none of them, for now.** Ring-based sends are the only one with a
real signal (2–7% less server CPU per request on a bare ring), but the engine writes from any
thread straight to the socket, so using them is a redesign of the write path, not a switch.
`SEND_ZC` loses everywhere on loopback; the others are within noise. Linux 7.0, Ryzen 7 7800X3D,
everything under `quiet.sh`, server on CPUs 0–3 (4 threads), `h2load` / `echo-bench` with 8
threads on CPUs 4–7 and 12–15; the backend already uses multishot accept and recv, a
provided-buffer ring, and `COOP_TASKRUN` + `SINGLE_ISSUER` + `DEFER_TASKRUN` rings.

**Send mechanisms on a bare ring.** The engine cannot switch to ring sends without that
redesign, so they were measured on a minimal HTTP/1.1 responder driven straight on akio-uring's
ring (the ignored `eval_server` test, `crates/akio-uring/src/eval.rs`): the same multishot accept
and recv as the backend, one fixed response per request from a static buffer (so `SEND_ZC` never
waits for a buffer to come back: its best case), sent with `write(2)` from the completion handler
(what the engine does), with `IORING_OP_SEND` entries submitted with the next wait, or with
`IORING_OP_SEND_ZC`; "+fixed" adds direct accept into a registered file table and
`IOSQE_FIXED_FILE` on every entry. 256 connections, 5 interleaved rounds of 5 s, medians;
throughput relative to `write`, and server CPU (user + system, from `/proc`) per request.

| Response (in flight per connection) | `write` req/s | SEND | SEND +fixed | SEND_ZC | SEND_ZC +fixed | CPU µs/req: write / SEND / +fixed / ZC |
|---|---:|---:|---:|---:|---:|---|
| 13 B body (16, pipelined) | 9,011,289 | 1.038 | 1.066 | 0.885 | 0.911 | 0.333 / 0.312 / 0.309 / 0.366 |
| 1 KiB (16, pipelined) | 7,302,214 | 1.035 | 1.046 | 0.880 | 0.866 | 0.546 / 0.527 / 0.525 / 0.622 |
| 16 KiB (1) | 495,080 | 1.033 | 1.039 | 0.877 | 0.881 | 8.08 / 7.82 / 7.79 / 9.20 |
| 64 KiB (1) | 296,010 | 1.018 | 1.025 | 0.768 | 0.772 | 13.52 / 13.27 / 13.21 / 17.64 |
| 256 KiB (1) | 110,173 | 1.011 | 1.016 | 0.733 | 0.738 | 36.3 / 35.8 / 35.8 / 49.5 |

- **`SEND_ZC`: not adopted.** 12–27% slower and 10–36% more CPU per request, worst for the large
  responses it is meant for. With `IORING_SEND_ZC_REPORT_USAGE` every notification said the
  kernel had copied the data: loopback (and a veth pair) cannot hand pages to the receiver, so
  zero-copy turns into a copy plus page pinning plus a second completion per send. It can only
  win with a real NIC and responses of 16 KiB and up, and then needs the send buffer held until
  its notification, which the engine's write queue does not do. Re-measure with
  `tools/bench/uring-eval.sh` on a host with a NIC.
- **Ring-based sends (`IORING_OP_SEND`): not adopted now; the one candidate worth a project.**
  +1–4% throughput and 2–6% less CPU per request than `write(2)`, most for small responses (the
  sends of a whole completion batch go to the kernel in the one `io_uring_enter` the loop makes
  anyway). In the engine, `Conn::send` from any thread writes straight to the socket and only
  queues the rest, and that write path is shared with epoll; ring sends need the bytes owned until
  their completion, one send in flight per connection, and ordering against direct writes from
  other threads. For the HTTP server the saved ~0.02 µs per pipelined request is ~2–3% of its
  CPU per request (0.9 µs at 4.5 M req/s on 4 cores), under the bar.
- **Registered files (direct accept, `IOSQE_FIXED_FILE`): not adopted.** On top of ring sends,
  +0.4–2.7%. In the engine there is nothing for them to save: counting submissions over a
  plaintext run (2.3 M requests, and 13.6 M pipelined) showed 520 entries in total, i.e. two per
  connection (the multishot recv and the reset watch) plus the loops' own; in steady state the
  backend submits no entry per request, and the only per-request system calls are the response
  `write` and a shared `io_uring_enter`. Direct descriptors also have no normal fd, which the
  direct `write` path from other threads needs.

**Engine A/B** (temporary patch of the reactor behind an environment switch, both variants in
every round, fresh server per run, `http-bench` / `bench-server`):

| Case | Registered ring fd (5 rounds) | `MSG_RING` wake-up, run 1 (5 rounds) | `MSG_RING`, run 2 (7 rounds) |
|---|---:|---:|---:|
| HTTP/1.1 plaintext, 256 connections | 0.985 | 0.995 | 1.002 |
| HTTP/1.1 pipelined 16 x 256 | 1.000 | 1.002 | 1.001 |
| TCP echo 64 B x 256 | 0.964 | 0.964 | 0.974 |
| TCP echo 16 KiB x 256 | 0.982 | 1.044 | 0.983 |
| `spawn_blocking` echo (`block-pool 0`), 64 B x 256 | 1.005 | 1.048 | 1.030 |
| `spawn_blocking` echo, 64 B x 64 | | | 0.987 |
| `spawn_blocking` echo, 1 KiB x 256 | | | 1.015 |

- **Registered ring fd (`IORING_REGISTER_RING_FDS` + `IORING_ENTER_REGISTERED_RING`): not
  adopted.** It saves the fd lookup of each `io_uring_enter`, and the loop makes about one enter
  per 20 requests at 256 connections: −3.6% to +0.5%, i.e. noise (the plain echo rows move ±10%
  between rounds on this host).
- **`MSG_RING` wake-ups: not adopted.** Another thread (a pool thread finishing a
  `spawn_blocking`, a cross-thread `close`) wakes the loop by writing its eventfd, which a
  pending `read` on the ring completes; with `IORING_REGISTER_SEND_MSG_RING` (6.13+) a thread
  without a ring can post a completion straight into the loop's CQ, so the loop no longer
  re-arms the eventfd read. It works (strace: 8,949 `io_uring_register` calls replaced 5,558
  eventfd writes in 2 s of pool echo), but the gain is only where wake-ups dominate and not clear:
  +3.0–4.8% for 64 B pool echo with 256 connections, +1.5% at 1 KiB, −1.3% with 64 connections;
  pool round trips are dominated by the pool's own futex wake-ups (~94% of the server's syscall
  time). Cross-thread `Conn::send` needs no wake-up at all unless the socket is full (it writes
  directly), so it gains nothing.
- **Already in use**: `COOP_TASKRUN`, `SINGLE_ISSUER`, `DEFER_TASKRUN` (fallbacks when refused),
  multishot accept and recv, the provided-buffer ring; `SQPOLL` is opt-in (`UringConfig::sqpoll`).
  Registered buffers would only serve `SEND_ZC` (fixed send buffers) or `READ_FIXED`; with
  multishot recv on provided buffers and direct writes there is nothing to register. Recv
  bundles and incremental buffer consumption were not tried.

### Telemetry overhead (engine A/B, `tools/bench`)

Measured 2026-11-16. Question (DEV-PLAN M6 "overhead measured on a quiet host"): what do the
engine's always-on counters and the callback timing cost? Three builds of the same commit, run
interleaved in one session under `quiet.sh` (5 rounds of 5 s, medians, a fresh server per run;
server on CPUs 0–3 with 4 threads, `h2load` / `echo-bench` with 8 threads on CPUs 4–7 and 12–15):
**default** (counters on, callbacks timed because the slow-callback threshold defaults to 100 ms),
**no timing** (`slow_callback_threshold: None`), **no counters** (no timing, and every
per-thread counter update compiled out). Ratios are against the default build; `±` is half the
min–max spread of the rounds.

| Load | backend | default | no timing | no counters |
|---|---|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns | epoll | 744,197 | 1.001 | 1.006 |
| HTTP/1.1 plaintext, 256 conns | io_uring | 791,360 | 0.998 | 1.002 |
| HTTP/1.1 pipelined ×16, 256 conns | epoll | 4,495,865 | 0.999 | 1.004 (±12%) |
| HTTP/1.1 pipelined ×16, 256 conns | io_uring | 4,632,963 | 0.998 | 1.001 |
| TCP echo 64 B × 256 (±4–8%) | epoll | 716,872 | 0.972 | 0.969 |
| TCP echo 64 B × 256 (±4–8%) | io_uring | 731,461 | 1.077 | 1.061 |
| TCP echo 1 KiB × 256 (±4–9%) | epoll | 702,327 | 1.023 | 1.034 |
| TCP echo 1 KiB × 256 (±4–9%) | io_uring | 776,740 | 0.990 | 0.983 |
| UDP echo 64 B × 64 (±9–11%) | epoll | 977,216 | 1.051 | 1.035 |

**Answer: no measurable cost.** The HTTP rows (spread ≤2% except one outlier round) put both
switches within ±0.6% of the default; the echo rows move both ways by more than any plausible
effect, inside their round-to-round noise (the closed-loop echo client is the bottleneck, see
"TCP, UDP and TLS echo"). The counters are plain loads and stores on a cache line owned by the
I/O thread, and the timing is one clock read per callback reused across a batch, so this matches
expectations; the defaults stay as they are.

**Collectors (ADR-015).** Registered collectors run only when metrics are rendered; on the request
path the change touches only `HttpMetrics`, which now also counts the request's HTTP version.
Same harness, 7 rounds, `http-bench` with and without `HttpMetrics::middleware()`, built from
`main` at `659f3c90` and from the collectors branch (all four in one session):

| Load | backend | `main`, no middleware | branch, no middleware | `main` + middleware | branch + middleware | branch / `main` with middleware |
|---|---|---:|---:|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns | epoll | 732,560 | 1.000 | 0.979 | 0.984 | 1.005 |
| HTTP/1.1 plaintext, 256 conns | io_uring | 775,805 | 1.004 | 0.979 | 0.982 | 1.003 |
| HTTP/1.1 pipelined ×16, 256 conns | epoll | 4,429,622 | 1.002 | 0.903 | 0.900 | 0.997 |
| HTTP/1.1 pipelined ×16, 256 conns | io_uring | 4,546,534 | 1.008 | 0.904 | 0.902 (±10%) | 0.998 |

No measurable change. The first version of the per-version counter (an extra atomic add at
dispatch, the version captured in the response closure) measured 0.988 on io_uring pipelined in
three runs; the version is now read from the request in the response filter, HTTP/1.1 is derived
(responses minus the other versions, kept monotonic), and the shard's layout keeps the status
class, latency sum and first latency bucket on one cache line. The middleware itself costs about
2% at 0.75 M req/s and 10% at 4.5 M req/s pipelined, on `main` as on the branch.

### Observability overhead (ADR-020, `tools/bench`)

Measured 2026-11-18 on gpu51 under `quiet.sh` (5 s runs, medians, a fresh server per run; server on
CPUs 0–3 with 4 threads, `h2load` with 8 threads on CPUs 4–7 and 12–15). **Off**: main (ab65d376)
against this branch's `http-bench`, 7 rounds. **On**: `crates/akio-export/examples/obs-bench.rs`
(the same routes) with one feature switched on, 5 rounds, against the branch's `http-bench`
(spans: against main, from a later run with the deferred-fields fix). `±` is half the min–max spread.

| Load (epoll) | off: branch / main | `HttpMetrics` | + per-route labels | `H2Stats` | spans 1% sampled | spans 100%, exported |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns | 1.000 / 1.050 (±4%) (io_uring 1.005) | 0.987 | 0.987 | 1.002 | 0.972 (±9%) | 0.746 |
| HTTP/1.1 pipelined ×16 | 0.989 / 0.998 (±3%) (io_uring 0.999) | 0.928 | 0.925 | 0.997 | 0.883 | 0.540 |
| h2c 64 conns × 16 streams | 1.080 / 0.993 (±13% / ±2%) (io_uring 1.019) | 0.923 (±9%) | 0.918 | 0.992 | 0.875 (±5%) | 0.547 |

**Answers.** With everything off the request path is unchanged (two runs: 0.989 and 0.998 for
pipelined epoll, the rest within ±1% or within noise). `H2Stats` costs nothing measurable; per-route
labels add about 0.5% to the existing `HttpMetrics` middleware (whose own ~7% at 4.6M pipelined
requests/s is the closure and response filter per request, unchanged by this work). Spans cost what
they do: at 1% sampling, an unsampled request span is a box, two random ids and the thread-local
enter (about 12% at 4.6M requests/s, 3% at 0.7M); at 100% every request also allocates its fields
and the exporter thread encodes and sends ~2.5M spans/s on the same four CPUs. Sample in
production (`sample_ratio`), or give the exporter thread its own CPU.

### OTLP export additions (ADR-064, same-run A/B)

Measured 2026-11-21 on gpu51 under `quiet.sh`. Question: do span events and links, OTLP logs,
exemplars and the export changes cost anything while they are off? `base` is `main` at
`b22519ae`, `new` the otlp-gaps branch, built in one session and run alternately, pinned to one
CPU (micro-benchmarks) or with the server on CPUs 0–3 (4 threads, epoll) and `h2load` (8
threads, 256 connections, 5 s) on CPUs 4–7 and 12–15. Medians; ratios are new / base.

| Benchmark | rounds | base | new / base |
|---|---:|---:|---:|
| akio-log `trace!` disabled, 2 key-values | 5 × 2 | 0.272 ns | 1.009 |
| akio-log `info_span!` with spans off, 2 fields | 5 × 2 | 0.615 ns | 0.998 |
| akio-log `span::enabled` (spans off) | 5 × 2 | 0.407 ns | 0.994 |
| akio-log `log_enabled!` disabled | 5 × 2 | 0.406 ns | 0.998 |
| `Histogram::observe` (no exemplars) | 7 | 4.643 ns | 1.005 |
| `HttpMetrics` middleware (exemplars off), HTTP/1.1 plaintext | 7 | 731,820 req/s | 0.999 |
| `HttpMetrics` middleware (exemplars off), pipelined ×16 | 7 | 4,284,243 req/s | 1.001 |

**Answers.** Disabled log and span statements are unchanged (within ±1%). A first version kept
an exemplar flag inside `Histogram` and measured 1.15 (inlined offer), then 1.04 (out of line, a
branch per observation); exemplars now live in their own `ExemplarHistogram`, and a plain
histogram is back at 1.005. The `HttpMetrics` middleware with exemplars off is unchanged. The
`akio_export` code itself runs on its own thread.

### Hot reload (engine A/B, `tools/bench`)

Measured 2026-11-18 on gpu51. Question (ADR-028): does the reloadable read buffer and backlog and
the resizable thread groups change the steady-state hot path? The changes there are a listener
bit tested in the poll token instead of one constant compared, a few per-iteration checks for a
retiring loop, and on io_uring the buffer group chosen from the completion's operation code.
`base` is `main` at `ab65d376`, `new` the branch; both built in one session and run interleaved
under `quiet.sh` (5 s runs, medians, a fresh server per run; server on CPUs 0–3 with 4 threads,
`h2load` / `echo-bench` with 8 threads on CPUs 4–7 and 12–15). Ratios are new / base; `±` is
half the min–max spread of the rounds.

| Load | backend | base | new / base |
|---|---|---:|---:|
| HTTP/1.1 plaintext, 256 conns (11 rounds) | epoll | 715,480 | 1.004 |
| HTTP/1.1 plaintext, 256 conns (11 rounds) | io_uring | 770,331 | 1.005 |
| HTTP/1.1 pipelined ×16, 256 conns (11 rounds) | epoll | 4,509,363 | 0.996 |
| HTTP/1.1 pipelined ×16, 256 conns (11 rounds) | io_uring | 4,658,051 | 0.999 |
| TCP echo 64 B × 1024 conns (5 rounds, ±2–4%) | epoll | 739,312 | 1.007 |
| TCP echo 64 B × 1024 conns (5 rounds, ±2–4%) | io_uring | 805,131 | 0.973 |
| TCP echo 64 B × 64 conns (5 rounds, ±3–15%) | epoll | 766,225 | 0.956 |
| TCP echo 64 B × 64 conns (5 rounds, ±3–15%) | io_uring | 746,246 | 0.933 |

**Answer: unchanged.** A first 5-round run put pipelined at 0.983 (epoll) and 0.991 (io_uring)
with a 1% spread; the 11-round rerun of the HTTP rows gives 0.996 and 0.999 (per-round ratio
medians 0.998 for both); this row moves by about 1% between runs of the same build on this
host. The echo rows move both ways inside their round-to-round noise (the closed-loop echo
client is the bottleneck, see "TCP, UDP and TLS echo").

### Shared I/O groups and I/O thread pinning (ADR-130, same-run A/B, `tools/bench/shared.sh`)

Measured 2026-11-26 on gpu51 under `quiet.sh` (10 s runs, 5 rounds, medians, a fresh server per
run; server on CPUs 0–3 with 4 I/O threads per group, `h2load` on CPUs 4–7 and 12–15). One
`http-bench` with 3 HTTP listeners: `dedicated` gives each listener 4 I/O threads of its own (12,
every listener before ADR-130), `shared` gives the 3 of them one group of 4; `-pinned` adds
`AKIO_PIN_IO_THREADS=1` (`EngineBuilder::pin_io_threads`). The load over 3 listeners is one
`h2load` per listener at once, summed; "1 of 3" loads the first listener only. `±` is half the
min–max spread of the rounds.

| Load | backend | dedicated | shared | dedicated pinned | shared pinned |
|---|---|---:|---:|---:|---:|
| server threads | | 14 | 6 | 14 | 6 |
| HTTP/1.1 plaintext, 256 conns over 3 listeners | epoll | 698,197 (±1%) | 706,187 (±6%) | 698,811 (±1%) | 720,701 (±3%) |
| HTTP/1.1 plaintext, 256 conns over 3 listeners | io_uring | 747,208 (±0%) | 648,189 (±11%) | 746,592 (±0%) | 754,270 (±1%) |
| HTTP/1.1 pipelined ×16, 256 conns over 3 | epoll | 4,446,505 | 4,503,939 | 4,450,225 | 4,497,299 |
| HTTP/1.1 pipelined ×16, 256 conns over 3 | io_uring | 4,979,515 | 5,015,334 | 4,982,537 | 5,046,587 |
| h2c 64 conns × 16 streams over 3 | epoll | 495,052 | 486,501 | 402,422 (±26%) | 314,248 (±9%) |
| h2c 64 conns × 16 streams over 3 | io_uring | 496,240 | 497,437 | 247,305 (±44%) | 315,127 (±20%) |
| HTTP/1.1 plaintext, 256 conns on 1 of 3 | epoll | 735,151 | 733,090 (±7%) | 736,027 | 735,270 |
| HTTP/1.1 plaintext, 256 conns on 1 of 3 | io_uring | 872,458 | 872,341 | 875,414 | 875,080 |

Server CPU per million requests (HTTP/1.1 over 3 listeners) is 5–6 s in every column.

**Why unpinned shared HTTP/1.1 swings.** Its rounds are bimodal (io_uring: 750k, 612k, 644k,
648k, 752k; an earlier run: 664k, 594k, 757k, 669k, 731k), while dedicated stays within 1%. A
diagnostic run (8 rounds each) sampled where the 4 I/O threads ran every 0.5 s: unpinned, two of
them sat on one CPU in 9 to 19 of 20 samples, the threads' CPU use ranged 50–99%, and requests/s
fell to 558k–641k; with the 4 threads pinned one per CPU, 0 of 20, 95–99% each, 682k–719k. With
as many busy I/O threads as CPUs the scheduler sometimes stacks two of them; 12 dedicated
threads on 4 CPUs keep every CPU busy anyway, at a third of a CPU each.

**Why pinned HTTP/2 falls.** HTTP/2 handlers ran on the logical pool (`H2Config::handlers_on_logical_pool`,
then on by default), whose threads share CPUs 0–3 here; a pinned I/O thread can no longer
move off a CPU a pool thread keeps busy. (Not measured separately: h2c with `handlers_on_logical_pool` off.)

**Answer.** Sharing costs nothing measurable once the I/O threads stay on their own CPUs: shared
and pinned matches or beats 12 dedicated threads with 4. Pinning is not the default: it helps
HTTP/1.1 and pipelined loads served inline, and hurts loads whose handlers run on the logical
pool (or next to other busy processes) on the same CPUs.

Single listener, before against after ADR-130 (`tools/bench/http.sh` with `BASE_DIR`, same
setup, `base` = `7d03a0f4`; the listener has 4 threads of its own, unpinned):

| Load | backend | base | new | new / base |
|---|---|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns (±6%) | epoll | 684,328 | 733,401 | 1.07 |
| HTTP/1.1 plaintext, 256 conns (±4–6%) | io_uring | 835,107 | 874,342 | 1.05 |
| HTTP/1.1 pipelined ×16, 256 conns | epoll | 4,561,560 | 4,499,332 | 0.99 |
| HTTP/1.1 pipelined ×16, 256 conns | io_uring | 5,120,609 | 5,014,336 | 0.98 |

### Pinning work-stealing workers (`pin_io_threads`, same-run A/B, `tools/bench/ws-pin.sh`)

Measured 2026-11-29 on gpu51 under `quiet.sh` (5 s runs, 5 rounds, medians, unpinned and pinned
interleaved, a fresh server per run; server on CPUs 0–3, client on 4–11). Work-stealing workers
(`http-bench … work-stealing`, `bench-server`, `skew-bench server … work-stealing`), unpinned
against one CPU each (`AKIO_PIN_IO_THREADS=1`; measured with a bench-only switch that pins the same
way before the option covered workers). `alone`: 4 workers. `over`: 8 workers on the 4 CPUs.
`noisy`: 4 workers, a busy loop pinned to CPU 0 and one to CPU 1 throughout. skew-bench: 64
connections at 20 µs of CPU per request, 4 of them at 500 µs. Bold: the rounds' ranges do not
overlap.

| Load | alone unpinned | alone pinned | ratio | over unpinned | over pinned | ratio | noisy unpinned | noisy pinned | ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 plaintext × 256 | 507,903 | 516,961 | **1.018** | 533,406 | 532,247 | 0.998 | 355,894 | 408,281 | **1.147** |
| h2c 64 × 16, handlers inline | 3,021,792 | 3,023,961 | 1.001 | 3,112,739 | 3,093,692 | 0.994 | 2,113,824 | 2,428,678 | **1.149** |
| h2c 64 × 16, handlers on the logical pool | 750,880 | 795,209 | **1.059** | 777,360 | 814,126 | **1.047** | 414,503 | 646,458 | **1.560** |
| TCP echo 64 B × 256 | 637,207 | 638,812 | 1.003 | 641,557 | 644,964 | 1.005 | 353,683 | 407,097 | **1.151** |
| skew-bench requests/s | 87,850 | 88,296 | 1.005 | 88,265 | 88,363 | 1.001 | 53,715 | 66,203 | **1.232** |
| skew-bench light p99 (µs, lower is better) | 1,271 | 1,264 | 0.994 | 1,262 | 1,264 | 1.002 | 2,460 | 1,989 | **0.809** |

HTTP/1.1 pipelined ×16 (alone only) was 3,543,008 against 3,546,044 (1.001).

**Answer: pinned is never slower, and much faster next to busy processes.** Unlike per-thread
event loops (above: pinned h2c on the pool fell by up to half), a worker pinned to a CPU that
something else keeps busy does not hold its connections hostage: its queue is stolen by the
workers on the other CPUs. Unpinned, the scheduler moves the workers around the busy loops
instead and loses 15–56 %. It stays opt-in: not measured are a busy process that is not pinned
itself, a server that shares its CPUs with another akio server, and multi-node hosts.
| h2c 64 conns × 16 streams | epoll | 485,114 | 486,138 | 1.00 |
| h2c 64 conns × 16 streams | io_uring | 496,445 | 497,068 | 1.00 |

**Answer: unchanged** within the noise of this host (the plaintext rows swing ±6% between rounds
for the reason above: 4 unpinned threads on 4 CPUs).

**Follow-up: HTTP/2 inline, and CPUs kept for the logical pool** (2026-11-26, same setup, the
3 listeners sharing one group, 5 rounds, `shared.sh all,h2`). `inline` serves HTTP/2 on the I/O
threads (`handlers_on_logical_pool` off); `pool N` is `reserve_pool_cpus(N)` with pinning: N of the 4 CPUs
for the logical pool, 4 − N pinned I/O threads on the others.

| Load | backend | shared | pinned | inline | inline pinned | pool 2 | pool 1 |
|---|---|---:|---:|---:|---:|---:|---:|
| h2c 64 conns × 16 streams over 3 | epoll | 485,155 | 312,891 (±20%) | 3,220,035 (±10%) | 4,010,784 (±1%) | 336,612 | 234,961 |
| h2c 64 conns × 16 streams over 3 | io_uring | 496,446 | 335,508 (±13%) | 3,445,100 (±11%) | 4,038,660 (±4%) | 840,488 (±14%) | 283,113 |
| HTTP/1.1 plaintext, 256 conns over 3 | epoll | 690,019 (±9%) | 716,531 | 615,243 (±13%) | 699,108 | 368,748 | 554,824 |
| HTTP/1.1 plaintext, 256 conns over 3 | io_uring | 718,045 (±5%) | 754,550 | 728,572 (±7%) | 753,743 | 429,682 | 656,317 |

**Answers.** (1) The pinned h2c drop is the logical pool's: served inline, h2c pinned is the
fastest and steadiest column. (2) Keeping CPUs for the pool does not get pooled h2c back above
the unpinned default on epoll (it does on io_uring with 2 + 2, with a wide spread), and costs
HTTP/1.1, which runs on fewer I/O threads. (3) The pool hand-off itself dominates trivial HTTP/2
handlers: on the same 4 CPUs, inline h2c serves 3.2M–4.0M requests/s against about 0.49M on the
pool (`H2Config::handlers_on_logical_pool`, on by default from 2026-11-25 to 2026-11-26), a ceiling that more CPUs for the
pool do not raise.

**Follow-up: the pool path with work stealing, and the pool's thread cap** (2026-11-26, same setup,
5 rounds, `shared.sh all,h2`, no pinning). HTTP/2 now runs inline by default; `h2pool` turns
`handlers_on_logical_pool` on, `cap N` caps the logical pool at N threads
(`PoolConfig::max_threads`; the default on these 4 CPUs is 32). Work stealing is one poller and 4
workers shared by the 3 listeners. "Threads after h2c" is the server's thread count after the h2c
case (6 without pool threads).

| h2c 64 conns × 16 streams over 3 | inline | h2pool (32) | cap 16 | cap 8 | cap 4 |
|---|---:|---:|---:|---:|---:|
| epoll (event loops) | 3,466,777 (±5%) | 485,785 | 483,260 | 456,821 | 380,733 |
| io_uring (event loops) | 3,572,412 (±8%) | 496,780 | 504,114 | 480,455 | 409,361 |
| work stealing (epoll) | 4,120,683 (±1%) | 488,080 | 489,025 | 469,483 | 390,489 |
| threads after h2c | 6 | 38 | 22 | 14 | 10 |

HTTP/1.1 plaintext over the 3 listeners (served inline in every column): event loops 610k–750k
with ±5–13% between rounds, work stealing 615k–620k (±1–2%) at about 6 CPU seconds per million
requests against 5 on event loops.

**Answers.** (1) The pool path's ceiling of about 0.49M requests/s is the same with event loops
(epoll, io_uring) and with work stealing, and steady to ±1%: it does not come from the I/O side.
(2) The pool does grow to its cap (32 threads) under 1,024 open streams, but the cap is not the
cause either: 16 threads give the same, fewer give less (cap 4: 0.38M–0.41M). With trivial
handlers, a ceiling that neither the I/O model, the CPUs left to the pool nor its thread count
moves points at the hand-off itself (the pool's one locked queue and a wake-up per job, then the
completion posted back to the loop), still to be profiled. (3) Inline, work stealing is the fastest
unpinned setup for h2c (4.12M ±1%, against 3.5M ±5–8% for unpinned event loops and 4.0M for pinned
event loops); for HTTP/1.1 it is steadier but slower than event loops.

**Profile of the pool path** (2026-11-26, same setup on epoll, `perf record -g` for 6 s,
`perf stat` for 5 s, `offcputime`; a build with frame pointers and line tables). Through the pool
the server serves about 455k requests/s at 407% CPU, about 9 µs of CPU per request; inline 3.17M at
306%, about 1 µs. 84% of the pool run's CPU is on the pool threads, 69% of it in the kernel.
Of all samples:

| Where | Share |
|---|---:|
| one `send()` per response from the pool thread (`H2Responder::send` → `Core::flush` → `ConnInner::send_owned`, a TCP segment each) | 41% |
| the connection's `Mutex<Core>`: futex sleeps and wake-ups, spinning (`H2Responder::send` locking it) | 30% |
| the logical pool itself (`try_execute`, `notify_one`) | 2–3% |
| HTTP/2 framing, HPACK, routing, TCP receive and the rest | 25% |

Per 5 s: 1.0M context switches and 4.5M futex calls (none inline), 55k CPU migrations (7
inline). **So the ceiling is not the pool's queue but what a pooled response does on its way
out.** Every response locks its connection's core from a pool thread, where up to 16 streams of
the connection finish at once and contend with each other and with the I/O thread feeding it.
Then it flushes on its own, one syscall and one segment per response, where inline the
responses of a read leave in one `writev`. Handing pooled responses back to the I/O thread
(queued, one wake-up per batch, encoded and written there together) would remove both;
replacing the pool's queue with per-thread queues would not.

**Pooled responses handed back to the I/O thread** (2026-11-26, `h2::Deferred`: a pool thread
queues its response beside the connection's lock, one drain per batch writes them on the
connection's own thread; same setup, h2c, builds `fdd95418` and the change alternating in each
of 5 rounds):

| h2c 64 conns × 16 streams over 3 | before | after | |
|---|---:|---:|---:|
| on the pool, epoll (event loops) | 485,691 | 672,919 (±1%) | +39% |
| on the pool, io_uring (event loops) | 497,691 | 648,257 (±1%) | +30% |
| on the pool, work stealing | 488,004 | 671,608 | +38% |
| inline, epoll (event loops) | 3,400,256 (±5%) | 3,283,220 (±2%) | noise |
| inline, io_uring (event loops) | 3,768,648 (±9%) | 3,693,347 (±7%) | noise |
| inline, work stealing | 4,119,715 (±1%) | 4,041,675 (±1%) | −2% (the inline path is unchanged) |

Profiled again (same method): about 7 µs of CPU per pooled request (from 9); no `send()` per
response any more (138k `writev` per 5 s for 2.9M responses, about 21 a write). What is left is
the logical pool's own hand-off, which the per-response writes had hidden: of all samples, 33%
are pool threads going to sleep on and waking from its condition variable, 41% the I/O threads
in `try_execute` (its one mutex, contended by 4 I/O and 32 pool threads, and an unconditional
`notify_one`, a futex wake per job), against 22% of HTTP/2 work (parsing, the batched encode and
write, the handler). 3.0M context switches per 5 s, about one per request.

**The logical pool's hand-off** (2026-11-26, `akio-pool`; same setup, h2c through the pool on 3
listeners sharing 4 threads on 4 CPUs, builds alternating in each of 5 rounds; light load: 3
listeners × 4 connections, one stream each, at a fixed rate for 10 s, server CPU of the whole run).
Three changes: a job wakes a sleeping thread only when no thread is free to take it
(`try_execute` used to `notify_one` for every job, a futex call even with every thread busy);
the requests of one HTTP/2 read go to the pool in one batch (`Pool::try_execute_batch`, one
lock); and before sleeping one thread at a time looks for work for 10 µs, yielding the CPU
between looks, but only while looking has lately found work. The steps measured on the way:

| h2c through the pool, requests/s (median of 5) | epoll | io_uring | work stealing |
|---|---:|---:|---:|
| before (`de638baf`) | 676,819 | 661,138 | 677,475 |
| + 1 thread busy-spinning for 50 µs | 636,622 | 584,759 | 650,683 |
| no spinning | 696,195 | 685,413 | 713,096 |
| spinning that yields the CPU, 50 µs | 699,821 | 716,419 | 782,173 |
| the same, only while it finds work, 10 µs | 693,649 | 710,853 | 750,714 |
| final (wake-ups counted per new job) | 755,413 (+12%) | 765,817 (+16%) | 810,185 (+20%) |

Busy-spinning took a whole CPU from the I/O threads (25% of the samples, profiled): the pool has
32 threads on these 4 CPUs, and every CPU was busy. Yielding keeps the saving without that. At
light load every variant first used about 10% more CPU than before (2k requests/s: 760–820 against
640–690 ms per 10 s; the same with no spinning at all, and the same when the old build ran twice
in a round, so not the run order): the wake-up count was taken from the queue's length, so with
jobs waiting every new job woke again the sleepers already woken for them, one more context switch
and 1.6 more futex calls per request (`perf stat` at 2k requests/s: 28.4k against 18.4k context
switches and 36.9k against 20.4k futex calls per 5 s, about 10k requests). Counted per new job
instead:

| Light load, server CPU per 10 s (median of 6) | 2k req/s | 20k req/s |
|---|---:|---:|
| before (run twice per round) | 670 ms | 3,235 ms |
| final | 700 ms (+4%) | 3,300 ms (+2%) |

The final row of the first table comes from its own run, whose `before` gave 675,022, 661,735 and
674,216 (the percentages are against those); the spread was within ±1%. Under load the per-job
count also gained most: the over-waking had cost there as well. At light load what is left is
within the spread of the old build run twice; `perf stat` counts 10% fewer futex calls than
before and as many context switches.

### Cryptography (`akio-crypto`, `--example bench` and `--example pk_bench`, CPU 2)

Hardware paths detected at run time: AES-NI, PCLMULQDQ, SHA-NI, SSE4.2 CRC32, AVX2, VAES +
VPCLMULQDQ + AVX-512 (AES-GCM at every length, AES-CTR from 256 bytes, CRC folding from 512 bytes), BMI2 + ADX. The comparison
columns are the RustCrypto crates `akio-crypto` replaced (also with run-time CPU detection;
crc32fast for CRC-32) and ring 0.17 for public-key operations.

| Operation (MB/s) | Size | akio-crypto | RustCrypto | ratio |
|---|---:|---:|---:|---:|
| SHA-1 | 16 KiB | 2,546 | 2,545 | 1.00 |
| SHA-1, BitTorrent piece | 256 KiB | 2,558 | 2,558 | 1.00 |
| SHA-256 | 16 KiB | 2,365 | 2,371 | 1.00 |
| SHA-256 | 1400 B | 2,189 | 2,221 | 0.99 |
| HMAC-SHA1 (STUN message) | 100 B | 647 | 623 | 1.04 |
| CRC-32 | 1400 B | 35,164 | crc32fast 30,400 | 1.16 |
| CRC-32 | 16 KiB | 74,885 | crc32fast 73,153 | 1.02 |
| CRC-32C | 1400 B | 40,383 | – | – |
| AES-128, one block, independent blocks (placement-sensitive, ADR-222 addendum 2) | 16 B | 3,946 | 4,411 | 0.89 |
| AES-128, one block, chained (CFB, KCP) | 16 B | 1,490 | 1,480 | 1.01 |
| AES-128-CTR | 1400 B | 16,980 | 8,306 | 2.04 |
| AES-128-CTR | 16 KiB | 29,115 | 11,140 | 2.61 |
| AES-128-CTR, AES-NI without VAES (ADR-222) | 1400 B | 10,720 | 8,253 | 1.30 |
| AES-128-CTR, AES-NI without VAES (ADR-222) | 16 KiB | 12,540 | 11,149 | 1.12 |
| AES-128-GCM seal | 1400 B | 8,644 | aes-gcm 1,944 | 4.45 |
| AES-128-GCM seal | 16 KiB | 15,316 | aes-gcm 2,153 | 7.11 |
| AES-128-GCM open | 16 KiB | 13,262 | aes-gcm 2,083 | 6.37 |
| AES-256-GCM seal | 16 KiB | 13,335 | aes-gcm 2,002 | 6.66 |
| ChaCha20-Poly1305 seal | 1400 B | 2,579 | 776 | 3.32 |
| ChaCha20-Poly1305 seal | 16 KiB | 4,606 | 1,921 | 2.40 |
| SHA-512 (AVX2 + BMI2 schedule) | 16 KiB | 994 | 823 | 1.21 |
| MD5 (portable) | 16 KiB | 822 | 815 | 1.01 |
| base64 encode | 1400 B | 2,696 | 2,744 | 0.98 |
| PBKDF2-HMAC-SHA1, 4096 rounds (kcptun key) | – | 0.54 ms | 0.57 ms | – |

| Operation (op/s) | akio-crypto | ring | ratio |
|---|---:|---:|---:|
| Ed25519 sign | 89,784 | 58,979 | 1.53 |
| Ed25519 verify | 27,714 | 31,874 | 0.87 |
| X25519 agreement | 36,488 | 36,512 | 1.00 |
| P-256 ECDSA sign | 59,837 | 75,840 | 0.79 |
| P-256 ECDSA verify | 25,138 | 26,140 | 0.96 |
| P-256 ECDH | 27,288 | 29,913 | 0.91 |
| P-256 key generation | 108,263 | 112,440 | 0.96 |
| P-384 ECDSA sign | 10,553 | 3,330 | 3.17 |
| P-384 ECDSA verify | 4,330 | 1,849 | 2.34 |
| P-384 ECDH | 4,387 | 3,579 | 1.23 |
| P-384 key generation | 19,331 | 3,586 | 5.39 |
| RSA-2048 PKCS#1 sign | 5,511 | 2,434 | 2.26 |
| RSA-2048 PKCS#1 verify | 200,748 | 65,392 | 3.07 |
| RSA-2048 verify + key parse | 153,716 | 65,392 | 2.35 |
| RSA-3072 PKCS#1 sign | 1,766 | 789 | 2.24 |
| RSA-3072 PKCS#1 verify | 100,719 | 30,486 | 3.30 |
| RSA-4096 PKCS#1 sign | 899 | 346 | 2.60 |
| RSA-4096 PKCS#1 verify | 64,911 | 17,534 | 3.70 |

The P-256 rows and X25519 run on BMI2 + ADX (`ec::hw`, `curve25519::hw`; `adx` in the detected
paths). With every hardware path off (`AKIO_CRYPTO_PORTABLE=1`, which also turns off SHA-NI for
the RFC 6979 HMACs) P-256 does 0.42× (sign), 0.58× (verify), 0.52× (ECDH) and 0.60× (key
generation) of ring, X25519 0.84×, and the handshakes 0.62× (X25519) and 0.49× (secp256r1) of
rustls. The P-256 rows above are from the previous pass; the next table has this pass.

#### P-256 whole-point assembly, wide comb, safegcd (`--example pk_bench`, `tls-bench handshakes 2`, CPU 2)

Median of five alternating rounds of the previous code (`7cefa48b`) and this pass. The host was
busy with another benchmark during the whole window (load average 9–10, the sibling of CPU 2
loaded), so every absolute rate is 20–30% below the quiet figures in the tables above; the
ratios are measured in the same run, `akio` and ring/rustls back to back.

| op/s (loaded host) | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| P-256 ECDSA sign | 46,445 | 73,287 | 72,238 | 0.77 | 1.25 |
| P-256 ECDSA verify | 18,601 | 19,281 | 19,131 | 0.98 | 1.04 |
| P-256 ECDH | 19,900 | 20,922 | 21,050 | 0.94 | 0.96 |
| P-256 key generation | 78,234 | 111,338 | 103,483 | 0.94 | 1.33 |
| TLS 1.3 full handshakes/s, secp256r1 | 4,363 | 5,290 | 4,027–4,601 | 0.94 | 1.12 |
| TLS 1.3 full handshakes/s, X25519 | 3,645 | 3,701 | 4,033–4,630 | 0.94 | 1.06 |

Cycles on this CPU (`perf stat`, quiet moments): a doubling 481 → 355 (whole-point assembly,
five in one frame), an addition 881 → 778, a mixed addition 618 → 564; the fixed-base
multiplication 40.5k → 31k (43 windows of 6 bits instead of 65 of 4: 6-bit and 7-bit combs tie,
5 and 8 bits are slower); the variable-base multiplication ~190k → 159k; the scalar inversion
20.9k → 7.0k and the field inversion 12.7k → ~7–9k (safegcd with assembly divsteps instead of
Fermat chains). With `AKIO_CRYPTO_PORTABLE=1` the portable safegcd lifts sign from 0.41× to about
0.45× ring and ECDH from 0.52× to 0.57×.

#### P-256 point formulas (`--example pk_bench`, `tls-bench handshakes 2`, CPU 2)

Median of five alternating rounds of the previous code (`1376b324`) and this pass, both against
ring 0.17 / rustls 0.23 in the same run, on a quiet host (load average about 1; the services
stopped by `quiet.sh`). On the same quiet host the previous code is already ahead of ring in
ECDH: the 0.96× above was a loaded-host figure.

| op/s (quiet host) | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| P-256 ECDSA sign | 103,471 | 105,399 | 76,155–76,287 | 1.36 | 1.38 |
| P-256 ECDSA verify | 28,319 | 28,834 | 26,268–26,309 | 1.08 | 1.10 |
| P-256 ECDH | 32,351 | 33,904 | 30,067–30,141 | 1.08 | 1.12 |
| P-256 key generation | 153,678 | 158,921 | 113,089–113,374 | 1.36 | 1.40 |
| TLS 1.3 full handshakes/s, secp256r1 | 5,504 | 5,489 | 5,115–5,157 | 1.07 | 1.07 |
| TLS 1.3 full handshakes/s, X25519 | 5,496 | 5,464 | 5,030–5,062 | 1.09 | 1.08 |

The change: OpenSSL's `ecp_nistz256` formulas in the whole-point assembly (addition 12M + 4S with
seven modular additions and subtractions instead of 11M + 5S with thirteen, mixed addition
8M + 3S with seven instead of 7M + 4S with fourteen, the doubling from `2Y` with a modular
halving: ten linear operations instead of fourteen), and a reduction step of seven instructions
instead of ten (`p₃` kept in `rdx`, `shlx`/`shrx` by `rbx = 32`). Cycles (`perf stat`, min of
five alternating rounds): doubling 355 → 348, addition 745 → 721, mixed addition 537 → 508,
variable-base multiplication 148.1k → 140.6k, the whole ECDH through the public API (decode,
multiply, invert, encode) 147.7k, fixed-base comb 29.8k → 28.9k, field inversion 6.2k. The
handshakes did not move: one ECDH is about 1% of a handshake.

Tried and left out, by the same measurement: the doubling's products reordered (independent
ones first, or the `Y` chain first) 8–10% slower; an OpenSSL-style reduction interleaved with the
product rows neutral (+1%); the `cmov` selections of the final subtractions replaced by
`xor`/`and` masks 10% slower. A doubling behaves as about 44 cycles per product whatever the
order, which is close to the throughput of the `mulx` and flag-reading instructions it issues
rather than to its dependency chain.

#### P-256 frame-resident comb and ECDH, RSA Karatsuba squaring (`--example pk_bench`, `tls-bench handshakes 2`, CPU 2)

2026-11-18, three alternating rounds of `main` (`ab65d376`) and this pass, against ring 0.17 /
rustls 0.23 in the same run, on the quiet host (`quiet.sh`); medians.

| op/s (quiet host) | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| P-256 ECDSA sign | 106,718 | 114,996 | 76,891–77,187 | 1.38 | 1.49 |
| P-256 ECDSA verify | 28,935 | 29,069 | 26,318–26,405 | 1.10 | 1.10 |
| P-256 ECDH | 33,886 | 34,701 | 30,223–30,328 | 1.12 | 1.15 |
| P-256 key generation | 159,957 | 179,385 | 114,507–114,982 | 1.40 | 1.57 |
| TLS 1.3 full handshakes/s, secp256r1 | 5,436 | 5,528 | 5,072–5,142 | 1.07 | 1.08 |
| TLS 1.3 full handshakes/s, X25519 | 5,417 | 5,468 | 4,913–5,002 | 1.08 | 1.10 |

The change: the fixed-base comb and the ECDH multiplication keep the accumulator in one assembly
frame for the whole multiplication. Each window's table entry is scanned with AVX2 and negated by
masks straight into the frame, the doublings and the addition run on it in place, and the special
cases (an accumulator at the identity, a zero digit) are masked selects on the frame instead of
`Jac` values copied in and out of every point routine. Key generation +12%, signing +8%, ECDH
+2.5%. Tried and left out: a 7-bit comb (37 rows of 64 points, 151 KiB) measured the same as the
6-bit one before this change and 2–3% slower after it (key generation 179k → 175k/s); an affine
ECDH table (one batched inversion, then mixed additions) and skipping the reductions of values
only multiplied in the doubling (one of its ten linear operations qualifies) were estimated at
break-even and 0.5%.

RSA on x86_64 without AVX-512 IFMA (measured on the same Zen 4 with the IFMA path switched off in
both builds): squaring at 48 and 64 limbs is now one level of Karatsuba over the 24- and 32-limb
squaring assembly, instead of a full multiplication. Verify 3072 39,851 → 41,994/s (+5.4%), 4096
22,170 → 24,155/s (+9.0%), with key parse +5.9% / +3.8%; 2048 and signing (CRT halves of 16–32
limbs) unchanged. A Karatsuba multiplication at 48 / 64 limbs was correct but is used only twice
per verification and was left out. CPUs with IFMA run 2048–4096-bit RSA on IFMA and do not reach
this code. `tools/ct-dudect p256` (60 s per target, hardware path): no leak (max |t| 3.48).

#### P-256 and X25519 on aarch64 (Apple M4 Pro, `--example pk_bench`)

2026-11-19, the first measurement of the aarch64 assembly (`ec::hw_aarch64`,
`curve25519::hw_aarch64`; tested since 2026-11-17, never benchmarked), macOS on an Apple M4 Pro
(14 cores), ring 0.17 in the same runs (its `ecp_nistz256-armv8` P-256 and fiat X25519). The
machine was shared with other builds (load average 7–10, at times far higher), so these are
medians of five alternating rounds of `main` (`436b47e7`) and this pass; the portable column is
`main` with `AKIO_CRYPTO_PORTABLE=1` (median of three rounds).

| op/s (M4 Pro, shared) | portable | assembly before | after | ring | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|---:|
| P-256 ECDSA sign | 46,803 | 99,487 | 108,571 | 85,350–86,622 | 1.15 | 1.25 |
| P-256 ECDSA verify | 17,042 | 34,355 | 34,817 | 33,242–33,509 | 1.03 | 1.04 |
| P-256 ECDH | 19,160 | 37,147 | 37,746 | 37,736–37,800 | 0.98 | 1.00 |
| P-256 key generation | 76,905 | 146,501 | 151,611 | 127,811–128,366 | 1.15 | 1.18 |
| X25519 | 48,708 | 57,511 | 57,067 | 54,619–54,794 | 1.05 | 1.04 |

The assembly field doubles P-256 against the portable code and gives X25519 +18%. Where the time
goes (a timing loop over the `P256A` twin's routines, release build): a Montgomery
multiplication 11.8 ns, a squaring 10.6 ns, a modular addition 5.5 ns (latencies, each feeding
the next), a Jacobian doubling 70 ns, an addition 122 ns, a mixed addition 84 ns, an inversion
1.66 µs, the variable-base multiplication 26.4 µs. The inversion was the portable part worth
moving: safegcd's divsteps went through `ct::mask` (a `black_box` round trip through memory per
condition). This pass:

- **Divsteps in assembly** (`hw_aarch64::divsteps_59`, the x86_64 twin's loop with masks from
  `ASR` and `SBFX`): inversion 1.66 → 1.26 µs. Signing has two inversions (the nonce modulo `n`,
  `Z` modulo `p`), key generation and ECDH one: sign +9%, key generation +3.5%, ECDH +1.6%.
- **OpenSSL's point formulas** for the twin's addition (12M + 4S) and mixed addition (8M + 3S),
  as on x86_64: seven modular additions and subtractions instead of fourteen. Addition
  122 → 108 ns, mixed addition 84 → 80 ns (within the noise of this machine).
- **Whole-point assembly: not done.** A doubling takes 70 ns where its critical path (four
  dependent multiplications and three additions) is about 64 ns at the measured latencies: the
  out-of-order core already overlaps the independent operations, and with 31 general registers
  the compiler keeps the operands of the inline `asm!` field operations in registers, so a
  whole-point block could only drop the moves between them. The x86_64 gain came from spills
  with 16 registers, which aarch64 does not have. A faster doubling would need a shorter field
  multiplication (about 50 cycles of latency; an interleaved reduction), not point-level assembly.

`tools/ct-dudect` on this machine: see docs/constant-time.md.

#### P-256 reduction without `mulx` in the whole-point assembly (`--example pk_bench p256`, `tls-bench handshakes 2`, CPU 4)

2026-11-22, three alternating rounds of `main` (`b789624f`'s `akio-crypto`) and this change,
against ring 0.17 / rustls 0.23 in the same runs, on the quiet host (`quiet.sh`); medians.

| op/s (quiet host) | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| P-256 ECDSA sign | 113,497 | 114,140 | 75,462–76,607 | 1.48 | 1.49 |
| P-256 ECDSA verify | 28,709 | 30,211 | 25,783–26,332 | 1.09 | 1.15 |
| P-256 ECDH | 34,611 | 35,187 | 30,005–30,129 | 1.15 | 1.17 |
| P-256 key generation | 176,170 | 178,270 | 113,214–113,631 | 1.55 | 1.57 |
| TLS 1.3 full handshakes/s, secp256r1 | 5,512 | 5,655 | 5,133–5,146 | 1.07 | 1.10 |
| TLS 1.3 full handshakes/s, X25519 | 5,429 | 5,536 | 5,028–5,051 | 1.08 | 1.10 |
| TLS 1.3 full handshakes/s, X25519, RSA-2048 certificate | 3,284 | 3,289 | 1,790–1,807 | 1.82 | 1.82 |

The change: each of the four steps of the point routines' Montgomery reduction (`f_redc_step`)
added `m·p₃·2¹⁹²` with one `mulx`; `p₃ = 2⁶⁴ - 2³² + 1`, so the two words of `m·p₃` are
`m - (m << 32)` and `m - (m >> 32) - borrow`, from the two shifts the step already makes for
`m·2⁹⁶`. A product now issues 16 (multiplication) or 10 (squaring) `mulx` instead of 20 / 14, and
the point routines are bound by the one multiplier port as much as by latency: in the timing
loop (`ec::hw::tests::timings`, not on the quiet host) a doubling went from 77–79 to 74–75 ns,
an addition from 144–147 to 141–142 ns, the variable-base multiplication from 28.6 to 27.7 µs.
Verification gains most (its double-scalar loop is additions and doublings with little else).
The X25519 handshake row moves too: its certificate is ECDSA P-256.

Measured and not kept: the same rewrite in the standalone field multiplication and squaring
(`reduce_p`), whose callers are latency-bound chains (the Fermat inversion): 1.25 → 1.26–1.28
µs, as much as the unchanged scalar inversion moved in the same runs, so no gain, and left out. Reordering the doubling was not tried again
(the existing order already starts the critical path `δ → α → α² → X₃ → Y₃` first and puts the
products off it in between). Lower latency for the multiplication itself (an interleaved
reduction) measured neutral in the 2026-11-17 pass. aarch64 is unchanged (its reduction uses
shifts only already).

#### RSA (`--example pk_bench rsa`, `tls-bench handshakes`, CPU 2)

Three alternating rounds of the previous code (`7f5c483a`, with this pass's benchmark files) and
this pass, against ring 0.17 / rustls 0.23 in the same run, on a quiet host (load average 1–2,
the services stopped by `quiet.sh`); the rounds agreed within 1%. "verify + key parse" builds
the public key from `(n, e)` before each verification, as ring's `RsaPublicKeyComponents` does on
every call: the cost of checking one certificate signature.

| op/s (quiet host) | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| RSA-2048 PKCS#1 sign | 1,192 | 3,910 | 2,429 | 0.49 | 1.61 |
| RSA-2048 PKCS#1 verify | 39,250 | 79,970 | 65,600 | 0.60 | 1.22 |
| RSA-2048 verify + key parse | 5,850 | 67,090 | 65,600 | 0.09 | 1.02 |
| RSA-3072 PKCS#1 sign | 371 | 1,455 | 787 | 0.47 | 1.85 |
| RSA-3072 PKCS#1 verify | 18,300 | 33,440 | 30,550 | 0.60 | 1.10 |
| RSA-3072 verify + key parse | 2,627 | 28,980 | 30,550 | 0.09 | 0.95 |
| RSA-4096 PKCS#1 sign | 156 | 755 | 345 | 0.45 | 2.19 |
| RSA-4096 PKCS#1 verify | 10,110 | 19,090 | 17,540 | 0.58 | 1.09 |
| RSA-4096 verify + key parse | 1,400 | 16,560 | 17,540 | 0.08 | 0.95 |
| TLS 1.3 full handshakes/s, X25519, RSA-2048 certificate | 775 | 2,586 | 1,800 | 0.43 | 1.44 |

Signing runs on AVX-512 IFMA here (`ifma` in the detected paths): radix-2⁵² almost Montgomery
multiplication, 416 cycles for 1,024 bits (84 ns at 4.93 GHz), 787 for 1,536 and 1,210 for 2,048;
a whole 1,024-bit CRT half-exponentiation takes 113 µs. Verification and CPUs without IFMA use
the BMI2 + ADX assembly: a 1,024-bit Montgomery multiplication 805 cycles (portable 1,245),
squaring 681 (portable 1,486), 2,048-bit 3,045 and 2,700 cycles. Measured on that path alone
(before the IFMA code), RSA-2048 signing was 0.99× ring and verification 1.20×. The MULX row
pattern (`mulx`, `adcx`, `adox` per product) runs at about 1.5 cycles per product on Zen 4 in a
probe, so the multiplication is near what this instruction mix allows. With
`AKIO_CRYPTO_PORTABLE=1` signing is 0.50× ring and verification 0.59× (the key parse no longer
dominates: 0.53×). Tried and dropped by measurement: computing the next reduction factor from a
register instead of memory (no change), `zmm` accumulators for 32 digits (slower than `ymm` with
the operands in registers), a second accumulator for the `m` products and splitting each step
into low/high halves at 32 and 40 digits (no gain: the shared multiply/shuffle pipes are the
limit), memory operands for the IFMA instructions (half the throughput on Zen 4). The two CRT
halves were later interleaved in one loop (next subsection): signing 1.61× → 2.20× ring.

#### RSA: both CRT halves in one IFMA loop (`--example pk_bench rsa`, `tls-bench handshakes`, CPU 2)

The two half-exponentiations of a signature (mod p and mod q) now run in lockstep through one
`asm!` loop (`amm20_x2` / `amm32_x2` / `amm40_x2`): each digit step does the scalar part and the
vector part of half 1, then those of half 2. One AMM alone waited on its serial chain (digit 0 →
`yᵢ = digit₀·k0` → the next digit 0, about 21 cycles per step at 20 digits for 14 cycles of
vector work); the two halves' chains are independent, so the core overlaps them. Each half keeps
its accumulator, `a` and `m` in registers (all 32 vector registers at 20 and 40 digits; `zmm` at
32 digits, where `ymm` does not fit); the zero register gave way to a zero-masked shift, the
reduction factors are read from memory and the output pointer waits in `k7`. Per half (timing
probe `bignum::ifma::tests::timing`, CPU 2):

| modulus | AMM before | AMM interleaved | exponentiation before | interleaved |
|---|---:|---:|---:|---:|
| 1,024 bits (20 digits) | 83.4 ns | 62.2 ns | 114.0 µs | 83.2 µs (1.37×) |
| 1,536 bits (32 digits) | 162.5 ns | 132.5 ns | 323.5 µs | 272.4 µs (1.19×) |
| 2,048 bits (40 digits) | 246.5 ns | 205.3 ns | 632 µs | 541 µs (1.17×) |

Three alternating rounds of `a965d26c` and this change on a quiet host (RSA-4096: four rounds of
2 s, the 1 s rounds after the 3072-bit row were unsteady); the rounds agreed within 0.5%:

| op/s | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| RSA-2048 PKCS#1 sign | 3,867 | 5,231 | 2,372 | 1.63 | 2.20 |
| RSA-3072 PKCS#1 sign | 1,436 | 1,691 | 770 | 1.87 | 2.19 |
| RSA-4096 PKCS#1 sign | 753 | 870 | 341 | 2.21 | 2.55 |
| TLS 1.3 full handshakes/s, X25519, RSA-2048 certificate | 2,559 | 2,976 | 1,760 | 1.45 | 1.69 |

Verification (public exponent, one modulus) is unchanged. Tried and left out: issuing both scalar
parts before both vector parts (it needs a second pair of broadcast registers, and the loop
already runs at about 15 cycles per half-step against roughly 13.5 cycles of multiply, shift and
broadcast work on the two shared pipes). Verification moved to IFMA later (next subsection).

#### RSA verification on IFMA (`--example pk_bench rsa`, `tls-bench handshakes`, CPU 2)

The public operation `sᵉ mod n` (verification, and the check of each signature before it is
released) now runs on AVX-512 IFMA as well, as left-to-right square-and-multiply over `e`: two new
single-modulus AMMs for public moduli, `amm64` (3,072 bits: eight `zmm` registers per number,
60 digit steps over operands padded to 64 digits) and `amm80` (4,096 bits: ten registers per
number, 30 of the 32, so the top lane shifts in zero by masking, the output pointer waits in `k7`,
the constants are set after the loop in registers of `m`, and the final carry ripple runs over
80 lanes in two words); 2,048 bits use the existing `amm40`. Into the `2^(52D)` form with one
AMM by `R'² mod n` (from `R² mod n` by a short division) and out of it with the last product, by
`s` instead of `s·R'`: 18 AMMs for `e = 65537`. The 64-bit path (no IFMA, and other sizes) does
the same in its own Montgomery form, 16 squarings and two multiplications instead of 17 + 2
plus the two conversions (one squaring was of 1). Building the key got cheaper too: `R mod n` and
`R² mod n` both from the long division (no Montgomery multiplication), whose quotient digits now
come from a precomputed reciprocal of the divisor's top limb (Möller–Granlund) with 64-bit
products instead of a 128-bit division and 128-bit products per digit; the byte conversions work
a limb at a time. Per operation (timing probe `bignum::ifma::tests::timing`, CPU 2):

| modulus | AMM | `s^65537 mod n` |
|---|---:|---:|
| 2,048 bits (40 digits) | 246 ns | 4.9 µs |
| 3,072 bits (60 of 64 digits) | 497 ns | 10.1 µs |
| 4,096 bits (80 digits) | 789 ns | 15.3 µs |

(3,072 bits ran 524 ns per AMM with all 64 steps. A whole verification on BMI2 + ADX took 12.5,
29.8 and 52.2 µs before.) Three alternating rounds of `62ea6318` and
this change on a quiet host, ring / rustls in the same runs; the rounds agreed within 1%:

| op/s | before | after | ring / rustls | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|
| RSA-2048 PKCS#1 verify | 80,005 | 200,748 | 65,392 | 1.22 | 3.07 |
| RSA-2048 verify + key parse | 66,674 | 153,716 | 65,392 | 1.02 | 2.35 |
| RSA-3072 PKCS#1 verify | 33,541 | 100,719 | 30,486 | 1.10 | 3.30 |
| RSA-3072 verify + key parse | 29,116 | 80,470 | 30,486 | 0.95 | 2.64 |
| RSA-4096 PKCS#1 verify | 19,170 | 64,911 | 17,534 | 1.09 | 3.70 |
| RSA-4096 verify + key parse | 16,707 | 50,850 | 17,534 | 0.95 | 2.90 |
| RSA-2048 PKCS#1 sign | 5,285 | 5,511 | 2,434 | 2.17 | 2.26 |
| RSA-3072 PKCS#1 sign | 1,712 | 1,766 | 789 | 2.17 | 2.24 |
| RSA-4096 PKCS#1 sign | 869 | 899 | 346 | 2.52 | 2.60 |
| TLS 1.3 full handshakes/s, X25519, RSA-2048 certificate | 3,002 | 3,270 | 1,802 | 1.67 | 1.82 |

Verification is 2.51× / 3.00× / 3.39× the previous code, 2.31× / 2.76× / 3.04× with the key
parse; signing gains 2–4% from the cheaper check. With `AKIO_CRYPTO_PORTABLE=1` (two alternating
rounds): verify 0.59× → 0.70× ring at 2,048 bits (0.60× → 0.70×, 0.57× → 0.69× at 3,072 and
4,096), with the key parse 0.53× → 0.66× (0.53× → 0.67×, 0.52× → 0.65×). The key parse is now
about a quarter of "verify + key parse" at 2,048 bits (1.8 µs: the division for `R²`, the copies,
the allocations); the AMMs themselves are latency-bound on one chain here, with no second
exponentiation to interleave.

#### Ed448, X448 and DSA (`--example pk_bench 448`, CPU 2)

2026-11-19, ADR-046, the same host through `quiet.sh` (load average 4–10 from processes outside
the benchmark lock during the runs; two consistent runs of three, the third 10–25% lower).
ring has none of these, so the ratio column is against our own Ed25519 / X25519:

| Operation (op/s) | akio-crypto | vs |
|---|---:|---|
| Ed448 sign | 3,520 | 0.04× Ed25519 sign |
| Ed448 verify | 2,630 | 0.11× Ed25519 verify |
| X448 agree | 3,515 | 0.10× X25519 |
| DSA 2048/256 verify (SHA-256) | 1,970 | 0.08× Ed25519 verify |

Ed448 and X448 are portable constant-time code on the generic seven-limb Montgomery field (no
assembly, no precomputed base-point table); they are not on any default fast path (TLS offers
x448 last).

#### P-521 (`--example pk_bench 521`, `tls-bench handshakes 2`, CPU 2)

2026-11-19, ADR-049, the same host through `quiet.sh` (load from processes outside the benchmark
lock during the run: the handshake rounds below vary by up to 30%). ring has no P-521, so the
comparison is OpenSSL 3.0.13 (`openssl speed ecdsap521 ecdhp521`, Ubuntu's build, which has
OpenSSL's 64-bit P-521 code) on the same core; P-521 has no hardware path here, so the default
and `AKIO_CRYPTO_PORTABLE=1` runs are the same code (best of the two):

| Operation (op/s) | akio-crypto | OpenSSL 3.0.13 | akio / OpenSSL |
|---|---:|---:|---:|
| P-521 ECDSA sign (SHA-512) | 5,651 | 5,190 | 1.09 |
| P-521 ECDSA verify | 2,562 | 2,441 | 1.05 |
| P-521 ECDH | 2,700 | 3,224 | 0.84 |
| P-521 key generation (`d·G`) | 10,903 | – | – |

On an Apple M-series core (not quiet) against Homebrew's OpenSSL 4.1: sign about 1.07×, verify
0.85–0.95×, ECDH about 0.54×.

Handshakes with the default configurations (the ClientHello now lists secp521r1, 2 bytes more),
before = `main` at `436b47e7`, three alternated rounds; best round of each side, as the load
outside the lock made single rounds unreliable:

| case | before | after | after / before |
|---|---:|---:|---:|
| X25519 | 5,391 | 5,411 | 1.00 |
| secp256r1 | 5,310 | 5,421 | 1.02 |
| X25519, RSA-2048 certificate | 3,169 | 3,253 | 1.03 |

#### AES-GCM by message size (`--example gcm-sizes`, CPU 2)

MB/s of message bytes with 13 bytes of AAD, median of three alternating rounds; before = `main`
at `a1cc9b49` (AES-NI + PCLMULQDQ, eight blocks per reduction), after = the VAES + VPCLMULQDQ +
AVX-512 kernel (sixteen blocks per loop iteration and reduction, AES rounds interleaved with the
GHASH of the previous group) with the fused short tail. Open copies the sealed message into the
working buffer first on both sides. ring 0.17 runs its VAES/AVX2 kernel on this CPU.

| AES-128-GCM | before | after | ring | after / ring |
|---|---:|---:|---:|---:|
| seal 64 B | 611 | 1,185 | 1,073 | 1.10 |
| seal 1 KiB | 4,539 | 7,623 | 7,809 | 0.98 |
| seal 1400 B | 4,249 | 8,163 | 7,377 | 1.11 |
| seal 16 KiB | 6,455 | 15,048 | 12,689 | 1.19 |
| seal 64 KiB | 6,540 | 15,862 | 12,845 | 1.23 |
| open 64 B | 532 | 1,120 | 928 | 1.21 |
| open 1 KiB | 4,034 | 7,178 | 7,053 | 1.02 |
| open 1400 B | 3,978 | 7,539 | 7,133 | 1.06 |
| open 16 KiB | 5,671 | 13,296 | 11,035 | 1.20 |
| open 64 KiB | 5,515 | 12,792 | 11,230 | 1.14 |

| AES-256-GCM | before | after | ring | after / ring |
|---|---:|---:|---:|---:|
| seal 64 B | 595 | 1,137 | 1,076 | 1.06 |
| seal 1 KiB | 4,135 | 6,932 | 7,240 | 0.96 |
| seal 1400 B | 4,008 | 7,055 | 6,599 | 1.07 |
| seal 16 KiB | 5,737 | 13,142 | 11,370 | 1.16 |
| seal 64 KiB | 5,858 | 13,819 | 11,623 | 1.19 |
| open 64 B | 575 | 1,059 | 926 | 1.14 |
| open 1 KiB | 3,416 | 6,596 | 6,591 | 1.00 |
| open 1400 B | 3,320 | 6,533 | 6,642 | 0.98 |
| open 16 KiB | 4,552 | 11,607 | 10,131 | 1.15 |
| open 64 KiB | 4,555 | 11,632 | 10,452 | 1.11 |

Width: on Zen 4 (512-bit operations issued as two 256-bit halves) the same kernel on 256-bit
registers (eight blocks per iteration) was slower at every size, so only the 512-bit kernel
ships: AES-128 seal 16 KiB 15,100 vs 13,100 MB/s, 1 KiB 7,600 vs 6,800, open 16 KiB 13,150 vs
11,775. Short messages gained from the tail, not the width: the last bytes of a message and `J0`
go through AES in one call and a short AAD, the tail ciphertext and the length block through
one GHASH call (it was three GHASH calls and a separate CTR pass), which doubled 64-byte
messages for every CPU with AES and carry-less multiplication instructions.

What was left for AES-GCM after this pass (1 KiB to 1.4 KiB at 0.96–1.11× ring, the 128-bit
path on CPUs with VAES but no AVX-512, the TLS record zero-fill) is the next subsection. Other
gaps: ChaCha20-Poly1305 below 1.4 KiB
was at 0.82–0.96× ring (now 1.11× for a 64-byte seal, 0.98× open, above ring from 1 KiB:
"ChaCha20-Poly1305 short messages" below) and CPUs without AVX-512 / IFMA ran the AVX2 ChaCha20 with a scalar
Poly1305 (now an AVX2 Poly1305: "Poly1305 on AVX2" below); P-256
ECDH is at 1.12× ring (a doubling ~348 cycles, about 44 per product whatever their order);
Ed25519 verification is portable; without IFMA RSA-2048 signing is at parity with ring; SHA-512 runs its message schedule on AVX2 with BMI2 rounds (portable elsewhere) and MD5 is portable (ADR-222 addenda).

#### AES-GCM: VAES-AVX2 kernel, masked tails, record zero-fill (`--example gcm-sizes`, `tls-bench records`, CPU 2)

Median of five alternating rounds of the previous code (`main` at `dbc7563f`) and this pass,
ring measured in the same runs, 13 bytes of AAD. Another workload kept the load average at
1.0–1.9 (CPU 2 itself was free); the ratios come from the same runs. "AVX2 kernel" is this
pass's VAES-AVX2 kernel forced on this Zen 4 (`AesGcm::with_cipher_avx2`): it stands in for CPUs
with VAES but no AVX-512 (Zen 3, Alder Lake / Raptor Lake), which were not available to measure;
"128-bit" is the AES-NI + PCLMULQDQ kernel those CPUs ran before.

| AES-128-GCM, MB/s | before | after | ring | after / ring | before / ring | AVX2 kernel | 128-bit | AVX2 / 128-bit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| seal 64 B | 1,204 | 1,383 | 1,075 | 1.29 | 1.11 | 1,198 | 1,192 | 1.01 |
| seal 1 KiB | 7,902 | 10,433 | 7,933 | 1.32 | 1.00 | 6,846 | 4,369 | 1.57 |
| seal 1400 B | 8,356 | 10,632 | 7,271 | 1.46 | 1.10 | 7,533 | 4,770 | 1.58 |
| seal 16 KiB | 15,273 | 15,610 | 13,435 | 1.16 | 1.18 | 12,671 | 6,310 | 2.01 |
| seal 64 KiB | 16,071 | 16,037 | 13,717 | 1.17 | 1.23 | 12,546 | 6,461 | 1.94 |
| open 64 B | 1,103 | 1,336 | 927 | 1.44 | 1.19 | 1,089 | 1,111 | 0.98 |
| open 1 KiB | 7,240 | 8,878 | 7,283 | 1.22 | 1.04 | 6,256 | 4,040 | 1.55 |
| open 1400 B | 7,814 | 9,515 | 7,416 | 1.28 | 1.05 | 7,061 | 4,325 | 1.63 |
| open 16 KiB | 13,588 | 13,784 | 11,727 | 1.18 | 1.20 | 11,112 | 5,589 | 1.99 |
| open 64 KiB | 13,109 | 13,031 | 11,692 | 1.11 | 1.13 | 11,082 | 5,586 | 1.98 |

| AES-256-GCM, MB/s | before | after | ring | after / ring | before / ring | AVX2 kernel | 128-bit | AVX2 / 128-bit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| seal 64 B | 1,137 | 1,250 | 1,076 | 1.16 | 1.06 | 1,141 | 1,128 | 1.01 |
| seal 1 KiB | 7,152 | 9,447 | 7,335 | 1.29 | 0.98 | 6,323 | 3,847 | 1.64 |
| seal 1400 B | 7,106 | 9,559 | 6,865 | 1.39 | 1.08 | 6,654 | 4,124 | 1.61 |
| seal 16 KiB | 13,167 | 13,652 | 11,545 | 1.18 | 1.11 | 11,795 | 5,712 | 2.06 |
| seal 64 KiB | 13,821 | 13,983 | 11,813 | 1.18 | 1.13 | 11,602 | 5,881 | 1.97 |
| open 64 B | 1,056 | 1,335 | 917 | 1.46 | 1.15 | 1,047 | 1,036 | 1.01 |
| open 1 KiB | 6,665 | 8,543 | 6,461 | 1.32 | 0.97 | 6,119 | 3,386 | 1.81 |
| open 1400 B | 7,057 | 8,700 | 6,862 | 1.27 | 1.04 | 6,557 | 3,610 | 1.82 |
| open 16 KiB | 12,004 | 12,104 | 10,427 | 1.16 | 1.13 | 10,509 | 4,473 | 2.35 |
| open 64 KiB | 11,490 | 11,584 | 10,019 | 1.16 | 1.12 | 10,202 | 4,478 | 2.28 |

TLS 1.3 records (seal + open, same rounds; rustls + ring in the same runs): AES-128-GCM 1 KiB
2,721 → 2,948 MB/s (1.51× → 1.58×), 16 KiB 6,555 → 6,707 (1.56× → 1.60×), 64 KiB 6,457 → 6,493;
AES-256-GCM 1 KiB 2,519 → 2,737 (1.42× → 1.55×), 16 KiB 5,930 → 5,976 (1.56×); ChaCha20-Poly1305
unchanged (918, 2,157, 2,129).

What changed:

- **The whole message in the AVX-512 kernel.** An AAD of up to 256 bytes is hashed inside the
  kernel; the last partial group (1 to 255 bytes) is loaded and stored under AVX-512 byte masks
  (k1–k4; masked-off bytes are neither read nor written) and hashed with `Hⁿ … H¹`, taken by a
  pointer into a power table padded with sixteen zero entries so the four vector loads never
  leave it; the length block and `E(J0)` (computed on one lane at the start, overlapping the
  first group) give the tag in the same call. A message under 256 bytes whose AAD, data and
  length block fit in sixteen blocks takes a short path: all of them are multiplied by
  `Hᵀ … H¹` and reduced once, the AAD and (when opening) the ciphertext products overlapping the
  AES rounds, with one vector each when both are at most 64 bytes. The first version without the
  short path lost 7% at 64 B (three dependent reductions: AAD, data, length block) and gained the
  same 32% at 1 KiB; the short path took 64 B from 1,112 to 1,383 MB/s.
- **VAES-AVX2 kernel** for CPUs without AVX-512, selected when CPUID reports VAES +
  VPCLMULQDQ + AVX2 with the OS saving the YMM state but no AVX-512: sixteen blocks per
  iteration in eight ymm registers, the AES rounds interleaved with the GHASH of the previous
  group (sealing) or the same group (opening), one reduction per sixteen blocks. VEX has only
  sixteen vector registers, so the round keys are broadcast from memory each round and the
  constants are memory operands. Eight blocks per iteration (four ymm states) was slower: 16 KiB
  seal 11,540 vs 12,660 MB/s, 1 KiB 6,530 vs 6,890, open within 1% (four independent AES states
  do not cover the latency of two AES pipes). It handles whole 256-byte groups; the rest of a
  message goes through the 128-bit path. Against ring's own VAES-AVX2 code on this host it is at
  0.86× (seal 1 KiB) to 1.11× (seal 64 B), 0.94× at 16 KiB.
- **TLS record zero-fill: kept at the time, removed since** (an `unsafe` step in akio-crypto,
  see "TLS record zero-fill removed" below). Measured in one run (three alternating rounds, AES-128-GCM,
  seal + open MB/s): the current code (zero-fill, then the AEAD out of place) 16 KiB 6,620 / 6,675,
  copying the plaintext into the record and sealing in place 6,256 / 6,259 (−6%; 64 KiB −8%,
  1 KiB −2%), and as a reference only, not committed, no zero-fill through `unsafe` `set_len`
  7,297 / 7,313 (+10%; 64 KiB +8%, 1 KiB +4%). A record-layer buffer reused across records
  would trade the memset for a memcpy, the cost of the copy variant. With the caller's `Vec<u8>`
  as output and `#![forbid(unsafe_code)]` in akio-tls, every safe variant writes the output
  twice, so the zero-fill (the cheaper second write) stays; removing it needs the `unsafe` step.
  ChaCha20-Poly1305 1 KiB records were 7% faster with the copy and in-place seal (the ChaCha
  out-of-place path costs more on short messages), 16–64 KiB the same or slower; not changed.

#### AES-GCM: the whole message on the VAES-AVX2 kernel (`--example gcm-sizes`, forced AVX2 key, CPU 2)

2026-11-19, three alternating rounds of `main` (`436b47e7`) and this pass through `quiet.sh`,
the VAES-AVX2 kernel forced on the Zen 4 (`AesGcm::with_cipher_avx2`: it stands in for Zen 3 and
Alder Lake / Raptor Lake, which have VAES but no AVX-512; no such host was reachable), 13 bytes
of AAD. The host was busy (load average 8–11 from other workloads, CPU 2 itself free) and
absolute MB/s moved by up to 40% between runs of the same binary, so the table gives the ratios
measured within one run, medians of the three rounds: the AVX2 kernel against the 128-bit
AES-NI + PCLMULQDQ kernel (what those CPUs ran before the AVX2 kernel existed) and against ring.

| AES-128-GCM | AVX2 / 128-bit before | after | AVX2 / ring before | after |
|---|---:|---:|---:|---:|
| seal 64 B | 1.01 | 1.12 | 0.98 | 1.03 |
| seal 200 B | 0.99 | 1.84 | 0.90 | 1.66 |
| seal 1 KiB | 1.47 | 1.81 | 0.92 | 1.05 |
| seal 1400 B | 1.50 | 1.82 | 0.89 | 1.20 |
| seal 4000 B | 1.73 | 1.90 | 0.92 | 1.01 |
| seal 16 KiB | 1.95 | 1.99 | 1.01 | 1.02 |
| open 64 B | 1.00 | 1.20 | 1.21 | 1.23 |
| open 200 B | 1.00 | 1.90 | 0.83 | 1.58 |
| open 1 KiB | 1.56 | 1.87 | 1.00 | 1.03 |
| open 1400 B | 1.57 | 1.94 | 0.90 | 1.20 |
| open 4000 B | 1.74 | 1.93 | 0.91 | 1.00 |
| open 16 KiB | 1.93 | 1.96 | 1.07 | 1.08 |

| AES-256-GCM | AVX2 / 128-bit before | after | AVX2 / ring before | after |
|---|---:|---:|---:|---:|
| seal 64 B | 0.91 | 1.13 | 0.88 | 0.99 |
| seal 200 B | 0.98 | 1.86 | 0.91 | 1.70 |
| seal 1 KiB | 1.51 | 1.89 | 0.88 | 1.13 |
| seal 1400 B | 1.70 | 1.89 | 1.23 | 1.25 |
| seal 4000 B | 1.75 | 2.01 | 0.95 | 1.08 |
| seal 16 KiB | 1.98 | 2.02 | 1.03 | 1.06 |
| open 64 B | 1.00 | 1.14 | 1.13 | 1.11 |
| open 200 B | 1.00 | 1.89 | 0.83 | 1.57 |
| open 1 KiB | 1.75 | 2.12 | 0.90 | 1.12 |
| open 1400 B | 1.69 | 2.09 | 0.88 | 1.14 |
| open 4000 B | 1.91 | 2.12 | 0.94 | 1.05 |
| open 16 KiB | 2.13 | 2.19 | 1.09 | 1.11 |

The AVX2 kernel used to take whole 256-byte groups only: the AAD was hashed before it, the rest
of the message (up to 255 bytes) ran on the 128-bit path, and the length block and `E(J0)` were
a third step, so a message under 256 bytes never reached it (ratio 1.00) and a 1 KiB message
paid three dependent GHASH reductions around it. Now one call per message (two when the TLS
record layer's input is split between two buffers): `E(J0)` first (one block, overlapping what
follows), the AAD (up to 256 bytes) in a GHASH pass before the groups, the groups, then the tail
and the length block. AVX2 has no byte masks, so the tail, the AAD before it and the length block
after it are copied into a zero-padded 544-byte stack buffer; the tail is encrypted in place on
four ymm vectors (up to 128 bytes) or eight, the keystream ANDed with 256 bytes of a constant
`0xff…ff 00…00` table from offset `256 - t` so the padding and the length block stay, and one
GHASH pass (up to sixteen blocks per reduction, from the power table's entry `16 - m`, the vector
past the last block meeting its zero entries) hashes the AAD (when there were no groups), the
tail and the length block. Opening hashes the buffer before decrypting it in place. The first
version (always eight vectors for the tail, a second buffer for the opened tail) measured
64 B at 1.05–1.09× the 128-bit kernel; four vectors for short tails and in-place opening took it
to 1.12–1.20×. Not tried: `vpmaskmovd` loads and stores straight from the message (dword
granularity, so a scalar remainder too; masked stores are slow on several AMD cores), and 128-bit VAES lanes for the tail (the stack buffer costs two copies of at most 255
bytes, a few nanoseconds). The AVX-512 kernel is unchanged.

#### ChaCha20-Poly1305 by message size (`--example chacha-sizes`, `tls-bench records`, CPU 2)

Median of five alternating rounds of the previous code (`main` at `7724cd2a`) and this pass,
ring measured in the same runs (13 bytes of AAD; open copies the sealed message into the
working buffer first). Another workload kept the load average at 1.2–2.6 during the window
(CPU 2 itself was free); the ratios come from the same runs. Hardware paths: AVX-512 and IFMA.

| MB/s | before | after | AVX2 path | portable | ring | after / ring | after / before |
|---|---:|---:|---:|---:|---:|---:|---:|
| seal 64 B | 283 | 412 | 300 | 300 | 498 | 0.83 | 1.46 |
| seal 1 KiB | 1,454 | 2,322 | 1,639 | 619 | 2,472 | 0.94 | 1.60 |
| seal 1400 B | 1,070 | 2,541 | 1,981 | 624 | 2,644 | 0.96 | 2.37 |
| seal 16 KiB | 1,752 | 4,597 | 2,264 | 661 | 3,536 | 1.30 | 2.62 |
| seal 64 KiB | 1,768 | 4,863 | 2,308 | 663 | 3,560 | 1.37 | 2.75 |
| open 64 B | 281 | 396 | 291 | 291 | 481 | 0.82 | 1.41 |
| open 1 KiB | 1,421 | 2,317 | 1,609 | 613 | 2,474 | 0.94 | 1.63 |
| open 1400 B | 1,062 | 2,501 | 1,937 | 618 | 2,637 | 0.95 | 2.35 |
| open 16 KiB | 1,698 | 4,270 | 2,173 | 650 | 3,353 | 1.27 | 2.51 |
| open 64 KiB | 1,709 | 4,558 | 2,213 | 655 | 3,356 | 1.36 | 2.67 |
| ChaCha20 alone, 16 KiB | 4,082 | 7,071 | | | | | 1.73 |
| Poly1305 alone, 16 KiB | 3,118 | 15,411 | | | | | 4.94 |

TLS 1.3 records with TLS_CHACHA20_POLY1305_SHA256 (seal + open, median of three alternating
rounds): 1 KiB 581 → 931 MB/s (rustls + ring 913, 0.64× → 1.02×), 16 KiB 828 → 2,141 (1,511,
0.55× → 1.42×), 64 KiB 818 → 2,124 (1,529, 0.53× → 1.39×).

What changed: ChaCha20 runs sixteen blocks per iteration in zmm registers (`vprold` rotations,
everything in the 32 vector registers), the rest of a message in one more group of sixteen,
eight (ymm) or four (xmm) blocks; the Poly1305 key block and the first three message blocks come
from one four-block call. Poly1305 absorbs eight blocks per step on AVX-512 IFMA (44-bit limbs,
`vpmadd52luq`/`vpmadd52huq`, lane `i` multiplied by `r⁸` per step and by `r⁸⁻ⁱ` at the end)
for runs of 256 bytes and more; shorter runs and CPUs without IFMA use a radix-2⁶⁴ scalar
loop (the 44-bit two-block loop it replaced was slower at every size: the AVX2 path above is
1.29–1.31× the previous code at 16–64 KiB with the same ChaCha20). The powers of `r` are
computed before the cipher pass so their multiplications overlap it. The TLS record layer seals
and opens ChaCha20-Poly1305 records out of place like AES-GCM (no copy first). Width: on Zen 4
the ymm kernel for the bulk was slower than the zmm one (ChaCha20 alone 16 KiB 4,650–5,600 vs
7,070 MB/s); the xmm kernel costs about as much per call as the ymm one, so a rest of more than
four blocks takes the wider group. Not done: stitching ChaCha20 and Poly1305 into one pass. The
two kernels alone bound a sequential seal at about 4,850 MB/s at 16 KiB and the measured 4,600
is within 6% of it; on Zen 4 both use the same vector pipes, and a scalar Poly1305 stitched
into the vector ChaCha20 (ring's design) is slower than IFMA. 64-byte messages are at 0.83×
ring: one four-block xmm call (latency-bound) and the scalar Poly1305 of six blocks.

#### TLS record zero-fill removed (`gcm-sizes`, `chacha-sizes`, `tls-bench records`, CPU 2)

The record layer zero-filled the space for a record's ciphertext (seal) or plaintext (open) in
the output `Vec<u8>` before the AEAD wrote it out of place (above: kept, because every safe
alternative wrote the output twice). akio-crypto now has hidden `encrypt_append` /
`decrypt_append` for AES-GCM and ChaCha20-Poly1305 that write straight into the vector's spare
capacity: the vector kernels through raw pointers they already took, the rest (the bytes after
the kernels' whole groups, the portable paths, the ChaCha20 head blocks) with
`MaybeUninit::write`, and the vector grows only once every byte holds a value (`akio_crypto::fill`,
docs/unsafe-review.md; Miri-checked on the portable paths). A failed open appends nothing and
zeroes what it wrote. akio-tls keeps `#![forbid(unsafe_code)]`.

Same-run A/B on this host, median of five alternating rounds of the previous code (`main` at
`f34c79e3`) and this change (both with `taskset -c 2`, `quiet.sh`), rustls 0.23 + ring in the
same runs. TLS 1.3 records, seal + open MB/s:

| Suite | Size | before | after | after / before | rustls + ring | after / rustls |
|---|---|---:|---:|---:|---:|---:|
| AES-128-GCM | 1 KiB | 2,924 | 3,168 | +8.3% | 1,810 | 1.75 |
| AES-128-GCM | 16 KiB | 6,518 | 7,062 | +8.3% | 4,116 | 1.72 |
| AES-128-GCM | 64 KiB | 6,435 | 6,876 | +6.9% | 4,156 ² | – |
| AES-256-GCM | 1 KiB | 2,688 | 2,906 | +8.1% | 1,692 | 1.72 |
| AES-256-GCM | 16 KiB | 5,781 | 6,283 | +8.7% | 3,754 | 1.67 |
| AES-256-GCM | 64 KiB | 5,695 | 6,119 | +7.4% | 3,892 ² | – |
| ChaCha20-Poly1305 | 1 KiB | 915 | 974 | +6.4% | 904 | 1.08 |
| ChaCha20-Poly1305 | 16 KiB | 2,146 | 2,216 | +3.3% | 1,497 | 1.48 |
| ChaCha20-Poly1305 | 64 KiB | 2,130 | 2,206 | +3.6% | 1,519 | 1.45 |

The AEAD alone, out of place as the record layer runs it (`--example gcm-sizes` /
`chacha-sizes`, same runs, MB/s): `from` zero-fills the vector first (the old record path),
`append` writes into its spare capacity.

| AEAD (kernel) | Size | seal from | seal append | open from | open append |
|---|---|---:|---:|---:|---:|
| AES-128-GCM (VAES-AVX-512) | 64 B | 1,223 | 1,266 (+3.5%) | 1,180 | 1,204 (+2.0%) |
| AES-128-GCM (VAES-AVX-512) | 1 KiB | 8,964 | 9,877 (+10.2%) | 8,747 | 9,637 (+10.2%) |
| AES-128-GCM (VAES-AVX-512) | 16 KiB | 14,211 | 15,657 (+10.2%) | 14,172 | 15,705 (+10.8%) |
| AES-128-GCM (VAES-AVX-512) | 64 KiB | 14,548 | 16,171 (+11.2%) | 14,603 | 16,247 (+11.3%) |
| AES-128-GCM (VAES-AVX2) | 16 KiB | 10,706 | 11,489 (+7.3%) | 11,131 | 11,862 (+6.6%) |
| AES-128-GCM (VAES-AVX2) | 64 KiB | 10,866 | 12,602 (+16.0%) | 11,687 | 12,639 (+8.1%) |
| AES-128-GCM (AES-NI + PCLMULQDQ) | 16 KiB | 5,709 | 5,916 (+3.6%) | 5,288 | 5,455 (+3.2%) |
| AES-256-GCM (VAES-AVX-512) | 16 KiB | 12,356 | 13,402 (+8.5%) | 12,380 | 13,524 (+9.2%) |
| ChaCha20-Poly1305 (AVX-512 / IFMA) | 64 B | 394 | 406 (+3.0%) | 383 | 395 (+3.1%) |
| ChaCha20-Poly1305 (AVX-512 / IFMA) | 1 KiB | 2,387 | 2,430 (+1.8%) | 2,367 | 2,441 (+3.1%) |
| ChaCha20-Poly1305 (AVX-512 / IFMA) | 16 KiB | 4,481 | 4,610 (+2.9%) | 4,475 | 4,631 (+3.5%) |
| ChaCha20-Poly1305 (AVX2) | 16 KiB | 2,148 | 2,180 (+1.5%) | 2,148 | 2,177 (+1.4%) |
| ChaCha20-Poly1305 (portable) | 16 KiB | 641 | 644 (+0.5%) | 642 | 644 (+0.3%) |

The ChaCha20-Poly1305 short-record cost of the out-of-place path (the earlier note: copy and
seal in place was faster at 1 KiB) is mostly gone: against a copy into the vector and an
in-place seal, `append` is −1.5% at 64 B (406 vs 412 MB/s), equal at 256 B and 1 KiB and +6% at
16 KiB; `from` was −4.4% at 64 B. In-place AES-GCM and ChaCha20-Poly1305 (the same
`gcm-sizes` / `chacha-sizes` rows of the earlier subsections) moved by −2.2% to +4.7% between
the two builds, within this host's run-to-run spread; an intermediate build without `#[inline]`
on the `Fill` helpers was 4–6% slower on 64-byte in-place messages (128-bit AES-GCM seal,
ChaCha20-Poly1305 open), which the final build does not show.

#### ChaCha20-Poly1305 short messages (`--example chacha-sizes`, `tls-bench records`, CPU 2)

Messages under about 1.4 KiB were below ring (64 B at 0.83×, 1 KiB 0.94–1.00×): a short message
is one latency-bound cipher call plus a scalar Poly1305, and the profile of a 64-byte seal was
62% the four-block xmm call that makes the Poly1305 key and the first three message blocks (about
21 cycles per round: sixteen registers, 48 instructions per round for four blocks). What changed:

- Four blocks run with one row of each block per zmm register (OpenSSL's layout: the column
  round, `vpshufd` turns the diagonals into columns, the diagonal round, back): 15 instructions
  per round instead of 48, with about the same dependency chain. It replaces the xmm kernel for
  the head of a message and for tails of up to four blocks. Kept: the word-sliced ymm (eight
  blocks) and zmm (sixteen) kernels. Two row sets side by side as an eight-block kernel was
  slower than the ymm one (ChaCha20 alone, 512 B: 127 vs 108 ns per call).
- A last partial group goes through the kernel under AVX-512 BW byte masks instead of a zeroed
  1 KiB buffer and two copies. Whole blocks of that group still use plain loads and stores: a
  first version masked every block of the group and lost 5–8% at 16 KiB when the buffer was not
  64-byte aligned (on Zen 4 a masked access that crosses a cache line costs tens of cycles).
- The head of a message is four or eight blocks, whichever leaves the cheaper rest by the
  measured kernel times (about 63 ns for a row group, 83 for a ymm group, 140 for a zmm group):
  256 B and 1400 B take one call fewer.
- The AEAD's Poly1305 absorbs the padded AAD, the ciphertext and the length block directly
  (fixed-size copies for a partial block) instead of going through the streaming buffer: no
  `memcpy` calls for a few bytes.

Median of five alternating rounds of the previous code (`main` at `62ea6318`) and this change,
ring in the same runs, MB/s (AVX-512 + IFMA path; the AVX2 and portable paths moved by 0–3%):

| MB/s | before | after | after / before | ring | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|---:|
| seal 64 B | 408 | 481 | 1.18 | 489 | 0.83 | 0.98 |
| seal 1 KiB | 2,440 | 2,646 | 1.08 | 2,440 | 1.00 | 1.08 |
| seal 1400 B | 2,566 | 3,137 | 1.22 | 2,598 | 0.99 | 1.21 |
| seal 16 KiB | 4,642 | 4,690 | 1.01 | 3,461 | 1.34 | 1.36 |
| open 64 B | 366 | 410 | 1.12 | 482 | 0.76 | 0.85 |
| open 1 KiB | 2,410 | 2,547 | 1.06 | 2,433 | 0.99 | 1.05 |
| open 1400 B | 2,534 | 3,056 | 1.21 | 2,576 | 0.98 | 1.19 |
| open 16 KiB | 4,315 | 4,385 | 1.02 | 3,289 | 1.31 | 1.33 |

Seal by size (`PROFILE_LEN`, three rounds): 192 B +15%, 256 B +47%, 448 B +38%, 512 B +11%,
960 B +19%, 2 KiB +4%. TLS 1.3 records with TLS_CHACHA20_POLY1305_SHA256 (seal + open, three
rounds): 1 KiB 987 → 1,038 MB/s (+5.2%, 1.09× → 1.15× rustls + ring), 16 KiB 2,225 → 2,240, 64 KiB
2,190 → 2,217. Left: opening 64-byte messages (0.85× ring; the tag must be checked before the
plaintext is written, so the cipher and the scalar Poly1305 cannot overlap), and the 512-byte
zeroed head buffer. Both done on 2026-11-22 (0.98× ring, and the cause was store forwarding,
not the order): "ChaCha20-Poly1305: opening short messages" below.

#### Poly1305 on AVX2 (`--example chacha-sizes`, the `avx2` key, CPU 2)

CPUs with AVX2 but without AVX-512 IFMA (Zen 2 and 3, most Intel client parts) ran Poly1305 on
the radix-2⁶⁴ scalar loop. Poly1305 now absorbs four blocks per step on AVX2 in radix 2²⁶
(poly1305-donna / OpenSSL's layout: limb `j` of four accumulators per register, 25 `vpmuludq`
per step, every step multiplied by `r⁴` and the last lane by lane by `r⁴, r², r³, r`) for runs
of 512 bytes and more; below that the powers of `r` cost more than the kernel saves (256–448 B
were 3–10% slower with it). Two accumulator sets (eight blocks per step) spilled out of the
sixteen ymm registers and were slower. Writing the differential test found that converting the
summed lanes back to radix 2⁶⁴ needs a second full carry pass (with `r = 1` and all-ones blocks a
carry ripples up to bit 128).

Measured on Zen 4 through the AVX2 key (`ChaCha20Poly1305::new_avx2`: AVX2 ChaCha20 and now AVX2
Poly1305; no host without AVX-512 was available), median of five alternating rounds against
`main`, MB/s: seal 1 KiB 1,654 → 1,767 (+6.8%), 1400 B 1,998 → 2,200 (+10.1%), 16 KiB 2,270 →
2,729 (+20.2%), 64 KiB 2,311 → 2,795 (+20.9%); open 16 KiB 2,190 → 2,617 (+19.5%). The default
path (AVX-512 + IFMA), the portable code and messages under 512 bytes are unchanged.

#### ChaCha20-Poly1305: opening short messages (`--example chacha-sizes`, `tls-bench records`, CPU 4)

Opening a 64-byte message was 0.84× ring while sealing one was 0.99×. The 2026-11-16 notes put
it down to the order (the tag must be checked before anything is decrypted, so the cipher and
the scalar Poly1305 cannot overlap); a profile on Zen 4 showed stalls instead: half of `open`'s
own samples sat right after reading the Poly1305 key. All three causes were loads that waited
for stores to commit, because Zen 4 cannot forward those stores to them:

- **The key.** The four-block row kernel stored the head with zmm stores into a zeroed buffer,
  and the key was read back with 8-byte loads at once. In a seal the XOR of the message runs in
  between; in an open the tag starts on it immediately. The kernel now also returns block 0's
  first 32 bytes in general registers (`vmovq`/`vpextrq` from a copy of the block before
  `vzeroupper`), and `start` is inlined so that the words are not stored into a returned `Head`
  and read back by the clamping as 16-byte loads (the next stall the profile showed).
- **The head buffer.** The keystream is written by a store-only variant of the row kernel into
  storage the caller owns (`HeadBuf`, uninitialised slots, borrowed by `Head`): no 512-byte
  zero fill, no byte masks, and no 256-byte `memcpy` when the array was moved into the returned
  `Head` (13% of a 64-byte seal or open in the profile).
- **The AAD's partial block.** The 13 bytes of TLS AAD were put together in a stack block with
  8-, 4- and 1-byte stores and read back as two words; the second spans several stores, so the
  load waited for them to commit, and when opening that is only once the ChaCha20 call still in
  flight retires. The two words are now assembled from the same loads by shifts, in registers.
  Store-to-load conflicts (`ls_bad_status2.stli_other`) per 64-byte open went down to about 7.5.

Also: below both vector thresholds `absorb_padded` goes straight to the scalar loop (the empty
AAD call and the frame for the IFMA powers are gone). Lengths whose head is eight blocks (by
the kernel costs: 193–448 bytes, then 705–960 and so on every 512 bytes, 1400 among them) keep
the zeroed buffer and read the key back from it.

Three alternating rounds of `main` (`b789624f`'s `akio-crypto`) and this change on the quiet
host, ring in the same runs, medians, MB/s (AVX-512 + IFMA path):

| MB/s | before | after | after / before | ring | before / ring | after / ring |
|---|---:|---:|---:|---:|---:|---:|
| seal 64 B | 482 | 542 | 1.12 | 488 | 0.99 | 1.11 |
| seal 1 KiB | 2,653 | 2,754 | 1.04 | 2,470 | 1.07 | 1.11 |
| seal 1400 B | 3,141 | 3,197 | 1.02 | 2,640 | 1.19 | 1.21 |
| seal 16 KiB | 4,686 | 4,644 | 0.99 | 3,511 | 1.33 | 1.32 |
| open 64 B | 402 | 471 | 1.17 | 480 | 0.84 | 0.98 |
| open 1 KiB | 2,585 | 2,697 | 1.04 | 2,465 | 1.05 | 1.09 |
| open 1400 B | 3,059 | 3,122 | 1.02 | 2,618 | 1.17 | 1.19 |
| open 16 KiB | 4,390 | 4,296 | 0.98 | 3,332 | 1.32 | 1.29 |

The 16 KiB rows are within the run-to-run spread (open 4,302–4,390 before, 4,267–4,404 after;
the code they run did not change). The AVX2 and portable keys at 64 B went from 311 / 277 to
335 / 302 MB/s (seal / open, both keys alike) (the AAD block and the head move apply to them too). TLS 1.3 records with
TLS_CHACHA20_POLY1305_SHA256, seal + open: 1 KiB 1,055 → 1,100 MB/s (1.16× → 1.21× rustls +
ring), 16 KiB 2,237 → 2,252, 64 KiB 2,215 → 2,252. Before this, two smaller steps were measured
on their own (same host, quiet): the store-only head without the key in registers took open
64 B to 428–431 MB/s, the key in registers alone did not move it (the returned `Head` still sent
it through memory). Left: opening is still about 13% slower than sealing at 64 bytes (the
Poly1305 chain cannot start before the kernel ends, where sealing overlaps the XOR), and the
eight-block heads (above) still go through the zeroed buffer.
`tools/ct-dudect` (new target `chacha20poly1305-open-tag-64`): see docs/constant-time.md.

#### fit's store: Argon2id, BLAKE2b-512, XChaCha20-Poly1305 (`--example store_bench`, CPUs 2-5 / CPU 2)

fit derives its store key with Argon2id (time 3, 64 MiB, 4 lanes) and seals entries with
XChaCha20-Poly1305 (akit A230, A231; ADR-179). Medians of five alternating rounds against the
previous code (`6080101e`), RustCrypto's `argon2` 0.5 and `blake2` 0.10, and Go's
golang.org/x/crypto v0.58.0 (`bench/results/store-crypto-2026-12-08/`). Argon2 runs on four CPUs
(`GOMAXPROCS=4`; RustCrypto's `argon2` is single-threaded without its `parallel` feature).

Argon2's compression G and BLAKE2b's are now written on rows of four words (the four columns of
`G`, then the diagonals), which the compiler vectorizes; on x86_64 with AVX2, Argon2's runs that
code compiled for AVX2 (a `#[target_feature]` copy in `hash::hw`, as RustCrypto's `argon2` does;
BLAKE2b's was no faster compiled for AVX2 and has none). Lanes go to threads only when each lane
has 1 MiB or more: below that, the threads started for every slice cost more than they saved.

| Argon2id (ms per call) | before | after | RustCrypto | Go (loop) |
|---|---:|---:|---:|---:|
| time 3, 64 MiB, 4 lanes (fit) | 43.29 | 32.51 | 67.60 | 22.83 |
| time 3, 64 MiB, 1 lane | 100.45 | 59.22 | 67.18 | 64.38 |
| time 1, 1 MiB, 4 lanes | 0.334 | 0.215 | 0.257 | 0.241 |
| time 1, 64 KiB, 4 lanes | 0.230 | 0.045 | 0.044 | 0.070 |

A pass over 64 MiB takes 13.0 ms on one lane (was 27.3; RustCrypto 15.9, Go 20.8) and 3.8 ms on
four (was 7.5; Go 6.5). The rest of a 64 MiB call, about 21 ms, is the kernel faulting in and
zeroing the memory (20.8 ms for 64 MiB alone). Go's benchmark loop reuses its heap after the first
call: one call in a fresh process, as fit makes when it opens its store, takes 35.4 ms. Without
AVX2 (`AKIO_CRYPTO_PORTABLE=1`) fit's setting takes 40.68 ms.

| BLAKE2b-512 (MB/s) | 64 B | 256 B | 1 KiB | 4 KiB | 16 KiB |
|---|---:|---:|---:|---:|---:|
| before | 395 | 868 | 994 | 1,032 | 1,043 |
| after | 509 | 1,205 | 1,392 | 1,444 | 1,463 |
| `blake2` 0.10 | 577 | 1,381 | 1,501 | 1,528 | 1,536 |
| Go `blake2b.Sum512` | 578 | 1,208 | 1,236 | 1,255 | 1,260 |

| XChaCha20-Poly1305 seal (MB/s) | 64 B | 1 KiB | 16 KiB |
|---|---:|---:|---:|
| akio-crypto XChaCha20-Poly1305 | 361 | 2,357 | 4,612 |
| akio-crypto ChaCha20-Poly1305 | 591 | 2,822 | 4,693 |
| RustCrypto XChaCha20-Poly1305 | 53 | 651 | 1,943 |
| Go XChaCha20-Poly1305 | 340 | 2,193 | 3,688 |

The HChaCha20 subkey per message (one ChaCha20 block) costs 39% at 64 B and 2% at 16 KiB, as in
Go; opening runs at the speed of sealing. XChaCha20-Poly1305 was not changed.

### Deflate (`akio-deflate`, `--example bench` and `--example pmd_echo`, CPU 2)

Against flate2 1.1 with the `zlib-rs` backend (AVX2/BMI2 paths chosen at run time; akio-deflate
is `#![forbid(unsafe_code)]` without SIMD); each program run takes the best of several rounds of
≥200 ms per cell, the table the median of 3 runs. Corpora: generated English-like text (4 MB),
JSON lines (4 MB), random bytes (1 MB), the repository's Rust sources concatenated (6.0 MB) and
the host's `libc.so.6` (2.1 MB). Inflate decodes zlib-rs's output of the same level.

| Corpus | Level | Ratio akio / zlib-rs | Deflate MB/s akio / zlib-rs | Inflate MB/s akio / zlib-rs |
|---|---:|---|---|---|
| text | 1 | 2.200 / 2.201 | 549 / 367 | 856 / 995 |
| text | 3 | 3.601 / 3.601 | 202 / 193 | 1,096 / 1,076 |
| text | 6 | 4.058 / 4.062 | 38 / 39 | 1,500 / 1,201 |
| text | 9 | 4.186 / 4.186 | 15 / 14 | 1,280 / 1,215 |
| JSON | 1 | 4.838 / 4.839 | 1,229 / 1,109 | 2,141 / 2,331 |
| JSON | 3 | 7.552 / 7.552 | 452 / 454 | 2,251 / 2,512 |
| JSON | 6 | 7.604 / 7.604 | 208 / 214 | 2,266 / 2,478 |
| JSON | 9 | 7.761 / 7.761 | 121 / 117 | 2,253 / 2,543 |
| random | 1 | 1.000 / 0.948 | 135 / 144 | 526 / 637 |
| random | 6 | 1.000 / 1.000 | 80 / 76 | 34,278 / 36,688 |
| Rust sources | 1 | 2.731 / 2.731 | 486 / 387 | 846 / 889 |
| Rust sources | 3 | 3.833 / 3.833 | 206 / 198 | 959 / 958 |
| Rust sources | 6 | 4.098 / 4.106 | 99 / 100 | 1,030 / 1,013 |
| Rust sources | 9 | 4.151 / 4.151 | 60 / 54 | 1,073 / 1,048 |
| libc.so.6 | 1 | 1.724 / 1.724 | 280 / 250 | 577 / 670 |
| libc.so.6 | 3 | 2.109 / 2.109 | 126 / 123 | 556 / 643 |
| libc.so.6 | 6 | 2.160 / 2.160 | 85 / 84 | 581 / 663 |
| libc.so.6 | 9 | 2.242 / 2.242 | 41 / 29 | 569 / 653 |

Output is never more than 0.2% larger than zlib-rs's in these cells; compression runs at
0.94–1.5× zlib-rs's speed, decompression at 0.83–1.25×. Stored blocks (random data at levels
≥3) inflate at 0.94×: they are copied once, straight into the output, and only their last 32 KiB
into the window (0.42× before, when they went through the window; the random level 6 cell is the
median of five alternating rounds of the old and new binaries, old 15,456 / 36,277).

permessage-deflate echo (client deflate → server inflate → server deflate → client inflate,
level 6, context takeover, JSON-like messages):

| Message | akio-deflate (echoes/s) | zlib-rs | ratio | wire bytes (both) |
|---|---:|---:|---:|---:|
| 64 B | 628,894 | 348,873 | 1.80 | 5 |
| 512 B | 80,625 | 79,044 | 1.02 | 80 |
| 4 KiB | 17,166 | 17,147 | 1.00 | 481 |
| 64 KiB | 1,375 | 1,404 | 0.98 | 6,897 |

### gzip on HttpArena's JSON bodies (ADR-206, same-run A/B, gpu51, 2026-11-30)

The `json-comp` bodies (25, 40 and 50 items of its dataset, serialized as the akio entry does),
gzip level 1, compressor reused and reset between bodies, against libdeflate 1.26 (the
`libdeflater` crate), all built with `-C target-cpu=native`; µs per body on CPU 2, median of
three alternating rounds of 20,000 bodies (best of five passes each):

| Body | main µs | now µs | libdeflate µs / bytes | akio bytes | CRC-32 main / now / libdeflate (ns) |
|---|---:|---:|---:|---:|---:|
| 25 items, 4,190 B | 7.37 | 3.79 | 8.30 / 1,012 | 1,266 | 1,469 / 79 / 57 |
| 40 items, 6,707 B | 11.18 | 5.44 | 10.90 / 1,421 | 1,828 | 2,352 / 103 / 90 |
| 50 items, 8,372 B | 10.15 | 6.53 | 12.68 / 1,696 | 2,198 | 2,938 / 130 / 111 |

main's 50-item body is cheaper than its 40-item one because its reset zeroed the whole hash
table after bodies over 8 KiB instead of hashing each position again. Now (CRC-32 on akio-crypto, a reset that
keeps the table, level 1 still `quick` with byte-identical output) a body takes 36–51% less than
on main and about half of libdeflate's time, for 25–30% more bytes.

HttpArena `json-comp`, akio-steal (main 4eedcbd6) against copies built with each change, three
rounds in rotating order; req/s at 4096 / 16384 connections (median of rounds, best of three
runs each) and bytes per response from the reported bandwidth:

| Entry | req/s | vs akio-steal | bytes per response |
|---|---|---|---|
| akio-steal | 220.4k / 213.3k | | 1.83 KB |
| **+ ADR-206 as merged (CRC-32 and reset)** | **274.2k / 262.6k** | **+23.2% / +22.0%** | 1.83 KB |
| + CRC-32 on akio-crypto (`quick` kept) | 239.4k / 232.8k | +8.6% / +9.1% | 1.83 KB |
| + greedy level 1, 1 candidate, matches ≤ 8, 14-bit table | 229.0k / 223.1k | +3.9% / +4.6% | 1.51 KB |
| + greedy level 1, 2 candidates, matches ≤ 16 | 204.7k / 200.3k | −7.1% / −6.1% | 1.46 KB |

The greedy variants (dynamic Huffman codes, libdeflate's approach) were not kept; ADR-206 has
their microbenchmark. The ADR-206 row is a separate run (akio-steal 222.5k / 215.3k in it, three alternating rounds);
the others are one four-way run. Logs: gpu51 `/root/arena/logs/wsjc-ab1`, `wsjc-ab2`, `wsjc-abf`.

### Static file cache in shards (ADR-236, same-run A/B, gpu51, 2026-12-04)

`crates/akio-http/examples/files-bench.rs` serves `Files` at its defaults (64 MiB, 32 shards) on
8 epoll event loops (CPUs 0-3,8-11). wrk runs with 8 threads on the other 8 CPUs. The files are
2.1 M random 8 KiB files on a tmpfs. The method is fit's I229.

The table compares the commit before (`788dd4de`), ADR-236 (`78d9e2fc`) and nginx 1.31.4 with
`open_file_cache`. Each figure is the median of three alternating rounds of 20 s:

| Scenario | Before QPS | ADR-236 QPS | ADR-236 / before | nginx QPS | ADR-236 / nginx |
|---|---:|---:|---:|---:|---:|
| random, 256 connections | 2,069 | 245,509 | 118.7x | 333,220 | 73.7% |
| random, 512 connections | 2,076 | 248,357 | 119.7x | 332,102 | 74.8% |
| random, 512, akit's defaults (8 shards) | 2,054 | 248,531 | 121.0x | – | 74.8% |
| one hot file, 256 connections | 616,390 | 614,924 | −0.2% | 486,061 | 126.5% |

At 512 connections:

- **CPU per request:** 520 µs before (one CPU busy), 31.9 µs now, 23.9 µs for nginx.
- **Latency:** p50 / p99 were 244 / 323 ms, now 1.78 / 6.74 ms; nginx 1.49 / 1.95 ms.

Before ADR-236, 88% of the busy CPU went to `Path` comparisons in the linear ring search under the
cache's one lock. Now locks are about 0.3% of the profile, and the rest of the gap to nginx is
the open, stat, read and close of every miss. Report, scripts and every run:
`bench/results/files-cache-shards-2026-12-04`.

On io_uring (a separate run the same day, nginx again in it):

| Scenario | Before QPS | ADR-236 QPS | ADR-236 / before | nginx QPS | ADR-236 / nginx |
|---|---:|---:|---:|---:|---:|
| random, 256 connections | 2,083 | 246,556 | 118.4x | 332,761 | 74.1% |
| random, 512 connections | 2,065 | 249,689 | 120.9x | 331,317 | 75.4% |
| one hot file, 256 connections | 666,045 | 665,181 | −0.1% | 484,478 | 137.3% |

Random files are level with epoll: the disk pool's syscalls bound both backends. The hot file is
8.2% faster than on epoll (p99 479 against 791 µs): it is served from the cache on the I/O
thread, where the backend matters.

### Brotli and Zstandard (`akio-brotli`, `akio-zstd`, `tools/codec-bench`, CPU 2, 2026-11-19)

Against the C reference libraries in the same process: libzstd 1.5.7 (the `zstd` crate, one-shot
calls on reused contexts, content checksum on as in ours) and Google's libbrotli 1.2.1
(`brotlic-sys`, one-shot calls, lgwin 22, decoding into a reused buffer), both built from their
bundled sources (libzstd picks its BMI2 paths at run time and uses its x86-64 assembly Huffman
decoder); akio-brotli and akio-zstd are `#![forbid(unsafe_code)]`, built for baseline x86-64.
Corpora (`tools/codec-bench/corpus.sh`): the Silesia corpus as one tar (the slowest levels on its
first 20 MB) and typical HTTP payloads: the workspace's `cargo metadata` JSON, the largest rustdoc
page and the search script of akio-http's documentation, and two DER certificate chains. Best of
three rounds of ≥300 ms (one call per round on Silesia; level 11 and level 19 compression timed
once). "Decompress" decodes the C library's stream with both decoders. "Before" is the same tool
built against the crates as they were before this pass (`436b47e7`), run right after on the same
host. The host was not idle (load 6 falling to 1 during the run, the "before" columns at the lower
load), so single cells move by about ±10%.

zstd:

| Corpus | Level | Size akio / C | Compress MB/s akio (before) / C | Decompress MB/s akio (before) / C | C / akio |
|---|---:|---|---|---|---:|
| Silesia (212 MB) | 1 | 70,907,335 / 73,216,948 | 300 (127) / 571 | 921 (852) / 1,120 | 1.22 |
| Silesia (212 MB) | 3 | 66,565,671 / 66,131,721 | 231 (86) / 360 | 839 (782) / 1,040 | 1.24 |
| Silesia, first 20 MB | 19 | 6,158,589 / 5,723,363 | 7.1 (7.1) / 5.5 | 1,173 (1,029) / 1,624 | 1.39 |
| JSON (657 KB) | 1 | 65,110 / 63,680 | 654 (275) / 1,242 | 3,101 (2,849) / 4,240 | 1.37 |
| JSON (657 KB) | 3 | 61,154 / 60,477 | 614 (203) / 1,073 | 3,034 (2,761) / 4,173 | 1.38 |
| JSON (657 KB) | 19 | 46,888 / 44,269 | 22 (22) / 4.3 | 3,503 (3,273) / 4,825 | 1.38 |
| HTML (45 KB) | 1 | 8,431 / 8,357 | 495 (233) / 1,147 | 2,008 (1,764) / 2,634 | 1.31 |
| HTML (45 KB) | 3 | 7,981 / 7,969 | 430 (175) / 943 | 1,998 (1,758) / 2,638 | 1.32 |
| HTML (45 KB) | 19 | 7,173 / 6,967 | 58 (56) / 3.9 | 1,998 (1,759) / 2,651 | 1.33 |
| JS (92 KB) | 1 | 24,974 / 24,919 | 399 (150) / 809 | 1,512 (1,286) / 2,107 | 1.39 |
| JS (92 KB) | 3 | 23,420 / 23,345 | 342 (108) / 655 | 1,471 (1,271) / 2,041 | 1.39 |
| JS (92 KB) | 19 | 20,726 / 20,102 | 27 (27) / 5.6 | 1,454 (1,252) / 2,012 | 1.38 |
| cert chain (2.7 KB) | 1 | 1,808 / 1,770 | 149 (57) / 386 | 816 (642) / 948 | 1.16 |
| cert chain (2.7 KB) | 3 | 1,791 / 1,770 | 127 (49) / 301 | 1,708 (1,331) / 2,104 | 1.23 |
| cert chain (2.7 KB) | 19 | 1,736 / 1,701 | 52 (37) / 11 | 1,488 (1,172) / 1,873 | 1.26 |
| cert chain (4.1 KB) | 1 | 2,654 / 2,636 | 176 (71) / 458 | 1,997 (1,621) / 2,543 | 1.27 |
| cert chain (4.1 KB) | 3 | 2,617 / 2,589 | 165 (60) / 364 | 1,926 (1,559) / 2,447 | 1.27 |
| cert chain (4.1 KB) | 19 | 2,563 / 2,531 | 50 (42) / 12 | 1,838 (1,487) / 2,323 | 1.26 |

The zstd decompression cells are from the second decoder pass (2026-11-20, quiet host, see below):
akio (main at `aca9e988`, the first pass) / C, measured in the same run. Our sizes on Silesia and
the certificate chains are after the literals change below ("zstd literals").

brotli:

| Corpus | Level | Size akio / C | Compress MB/s akio (before) / C | Decompress MB/s akio (aca9e988) / C | C / akio |
|---|---:|---|---|---|---:|
| Silesia (212 MB) | 1 | 68,088,477 / 73,455,775 | 117 (111) / 359 | 469 (397) / 585 | 1.25 |
| Silesia (212 MB) | 4 | 63,972,366 / 64,132,974 | 78 (23) / 133 | 565 (489) / 720 | 1.27 |
| Silesia (212 MB) | 5 | 58,932,318 / 59,510,923 | 46 (19) / 89 | 545 (468) / 718 | 1.32 |
| Silesia (212 MB) | 6 | 57,954,494 / 58,432,310 | 36 (14) / 77 | 564 (478) / 744 | 1.32 |
| Silesia, first 20 MB | 11 | 5,599,940 / 5,346,712 | 0.7 (0.7) / 1.0 | 513 (473) / 535 | 1.04 |
| JSON (657 KB) | 1 | 62,442 / 67,165 | 384 (383) / 1,048 | 1,744 (1,318) / 1,877 | 1.08 |
| JSON (657 KB) | 4 | 54,756 / 54,633 | 228 (193) / 324 | 2,186 (1,649) / 2,448 | 1.12 |
| JSON (657 KB) | 5 | 48,018 / 48,884 | 164 (127) / 203 | 2,365 (1,747) / 2,703 | 1.14 |
| JSON (657 KB) | 6 | 47,205 / 47,678 | 138 (110) / 184 | 2,467 (1,788) / 2,877 | 1.17 |
| JSON (657 KB) | 11 | 43,630 / 41,742 | 0.6 (0.6) / 1.3 | 2,296 (1,690) / 2,750 | 1.20 |
| HTML (45 KB) | 1 | 7,976 / 8,716 | 249 (241) / 811 | 1,209 (915) / 1,514 | 1.25 |
| HTML (45 KB) | 4 | 7,499 / 7,573 | 179 (136) / 274 | 1,297 (1,011) / 1,679 | 1.30 |
| HTML (45 KB) | 5 | 7,069 / 6,890 | 71 (38) / 150 | 1,300 (1,002) / 1,734 | 1.33 |
| HTML (45 KB) | 6 | 7,021 / 6,826 | 68 (37) / 136 | 1,306 (1,011) / 1,745 | 1.34 |
| HTML (45 KB) | 11 | 6,739 / 6,048 | 2.0 (1.9) / 1.6 | 1,126 (896) / 1,436 | 1.27 |
| JS (92 KB) | 1 | 23,344 / 25,616 | 138 (138) / 555 | 830 (628) / 1,054 | 1.27 |
| JS (92 KB) | 4 | 21,890 / 22,546 | 97 (80) / 134 | 954 (738) / 1,234 | 1.29 |
| JS (92 KB) | 5 | 20,918 / 20,789 | 58 (40) / 91 | 946 (724) / 1,247 | 1.32 |
| JS (92 KB) | 6 | 20,793 / 20,585 | 54 (37) / 82 | 962 (733) / 1,264 | 1.31 |
| JS (92 KB) | 11 | 19,936 / 19,077 | 3.0 (3.0) / 1.6 | 845 (666) / 1,062 | 1.26 |
| cert chain (2.7 KB) | 1 | 1,721 / 1,868 | 55 (48) / 244 | 356 (279) / 455 | 1.28 |
| cert chain (2.7 KB) | 4 | 1,717 / 1,759 | 52 (46) / 86 | 371 (304) / 469 | 1.26 |
| cert chain (2.7 KB) | 5 | 1,734 / 1,694 | 51 (46) / 73 | 371 (301) / 476 | 1.28 |
| cert chain (2.7 KB) | 6 | 1,734 / 1,694 | 48 (46) / 72 | 371 (302) / 477 | 1.28 |
| cert chain (2.7 KB) | 11 | 1,693 / 1,615 | 6.3 (6.5) / 1.1 | 368 (297) / 466 | 1.27 |
| cert chain (4.1 KB) | 1 | 2,598 / 2,736 | 69 (55) / 288 | 407 (325) / 498 | 1.23 |
| cert chain (4.1 KB) | 4 | 2,563 / 2,611 | 65 (52) / 102 | 434 (365) / 524 | 1.21 |
| cert chain (4.1 KB) | 5 | 2,593 / 2,549 | 65 (1.6) / 92 | 448 (372) / 546 | 1.22 |
| cert chain (4.1 KB) | 6 | 2,593 / 2,549 | 63 (1.6) / 89 | 448 (372) / 546 | 1.22 |
| cert chain (4.1 KB) | 11 | 2,515 / 2,430 | 2.2 (0.7) / 1.2 | 462 (380) / 571 | 1.24 |

The brotli decompression columns are from a second decoder pass (2026-11-20, quiet host, same tool
and corpus script; the JSON is regenerated, 656 KB): "(aca9e988)" is the decoder after the first
pass, built into the same tool and run alternately with this one (two rounds each on the HTTP
payloads, one on Silesia), best cell kept. Brotli decoding now takes 1.08–1.34× libbrotli's time on
the HTTP payloads (was 1.42–1.73×) and 1.04–1.32× on Silesia (was 1.13–1.56×). The slow payloads
were not bound by context maps: at levels 5–6 libbrotli writes a single literal tree for the HTML
and JavaScript files, and about 90% of their bytes come from copies (HTML at level 5: 2,136
commands, 2,193 literals, 40,884 copied bytes, distances mostly 16 or more, copies mostly 16 bytes
or fewer), so the time went to the per-command path (about a million instructions per decode of the
HTML page at 4.1 per cycle, the loop's state spilled to the stack) and, on the certificate chains,
to building prefix code tables (40% of the time). What changed (output unchanged): the command loop
keeps the bit reader, the output, its position and the last distances in locals, checks the
meta-block end, the limit and the window's spare room as one position per write (`make_room` past
it), takes distance contexts and the 16 short distance codes from tables, decodes a distance code
and its extra bits from one refill, masks the command symbol into a 1024-entry table instead of `%
704`, and looks up roots of a fixed 256 entries without bounds checks; prefix code tables are built
from the lengths as they are read (symbols with a code and counts per length, so no pass over the
symbols without one; codes up to 8 bits straight into the root, longer ones sorted for second-level
tables sized as Google's `NextTableBitSize`; bit reversal through a byte table, since x86-64 has no
instruction for `reverse_bits`), and the code length code gets a 32-entry table instead of a
256-entry one; copies of up to 32 bytes with a period under 16 go in 8-byte chunks instead of
`memmove`/`memset` calls; the output is zeroed ahead only up to the end of the meta-block, so a
small output decoded under a large limit no longer zeroes 128 KiB first (`BENCH_BR_LIMIT=16777216`,
level 5: the 2.7 KB chain 266 → 370 MB/s, the 4.1 KB one 337 → 446 MB/s, against 300 → 371 and 372 →
448 with an exact limit). Still `#![forbid(unsafe_code)]` and baseline x86-64 (no BMI2 paths).

**Decompression** went from 1.7–2.4× libzstd's time to 1.3–1.7× and from 1.4–3.1× libbrotli's to
1.1–1.7×. On Silesia zstd takes 1.32–1.33× libzstd's time at levels 1 and 3 (1.57× at 19) and
brotli 1.46–1.54× libbrotli's at levels 1–6 (1.13× at 11). On the HTTP payloads zstd takes
1.45–1.66× and brotli 1.42–1.73×; context-modelled brotli streams of a few tens of kilobytes (HTML,
JavaScript at levels 5–6) are the slowest, where per-literal context lookups and table building
weigh most. The ~1.5× goal is met on Silesia (zstd level 19: 1.57×), for zstd on JSON and HTML,
and for brotli at levels 1–4 on JSON and on the 4 KB chain; elsewhere it is missed by up to 0.23×
(brotli 1.55–1.73× on HTML, JavaScript, the 2.7 KB chain and JSON at levels 5–11; zstd 1.59–1.66×
on JavaScript and the chains). What changed (output unchanged): the output is the window, zeroed
one block (zstd) or 128 KiB (brotli) ahead and never past the limit, so literals and matches are
copied in 16-byte chunks instead of through `Vec::extend_from_within`; bit readers live in locals
(brotli's lived in `self`, which kept LLVM from holding it in registers across output stores),
zstd's with branch-free reads, brotli's refilled by ORing in the next 8 bytes without a branch on
the bits left; zstd decodes its four Huffman streams in lockstep from tables sized for unchecked
lookups and references the predefined sequence tables instead of copying them per block; brotli
decodes three literals per refill, through a context → tree offset table per block type (none at
all when a block type's context map has one tree), with a 704-entry command table and prefix code
tables built in place. A double-symbol Huffman table for zstd literals was tried and dropped
(slower on Zen 4). (The brotli decoding figures in this paragraph are from before the second
pass described under the brotli table.)

**zstd decoding, second pass** (2026-11-20, no API change, output unchanged; the zstd
decompression cells above). Measured on a quiet host (the bench host's `quiet.sh`: no desktop,
model service or kind cluster), CPU 2, both builds alternated twice, best of each; the
first pass's numbers for main (`aca9e988`) reproduced within 2%. libzstd's time over ours went
from 1.46–1.64× to 1.16–1.39× on the HTTP payloads and from 1.32–1.33× / 1.57× to 1.22–1.24× /
1.39× on Silesia: JavaScript 1.38–1.39× (was 1.59–1.61×), the 2.7 KB chain 1.16–1.26×
(1.49–1.64×), the 4.1 KB chain 1.26–1.27× (1.63–1.64×), JSON 1.37–1.38×, HTML 1.31–1.33×; every
cell is under 1.4×. Still `#![forbid(unsafe_code)]`, baseline x86-64, no BMI2 paths. Profiles
(`perf`) showed two costs: on the chains (raw literals, 100–170 sequences, three FSE-coded tables
per frame) building tables weighed most, and every call allocated and zeroed about 20 KB of them;
on JavaScript (6,100–7,100 sequences) the sequence loop ran about 1.6× libzstd's instructions (at an
IPC of 5.4) and spilled values to the stack. What changed:
- the decoding tables and the literals buffer are kept per thread between calls (libzstd's reused
  context; about 20 KB, plus up to 32 KiB of literals), and literal buffers are no longer zeroed;
- sequences are decoded in batches of 64 and then executed: two loops with fewer live values;
  when the extra bits total less than 31 (libzstd's condition) one read takes the extra bits and
  the three state updates of a sequence; the three tables sit side by side (one base register),
  the predefined ones copied in only when the mode changes; a sequence ending 16 bytes or more
  before the end of the room and of the literals is copied in 16-byte chunks after two
  comparisons, with no overflow checks;
- the four Huffman streams use libzstd's fast loop: bits left-aligned in a register above a
  marker bit, refilled from the marker's position, the table's accuracy log a constant (one copy
  of the loop per log), up to 8 symbols per stream between refills while every window lies in
  its stream;
- FSE tables are built straight into the decoding entries, Huffman weight tables on the stack.

Tried and dropped: a bit reader keeping its position as the slice length (worse code on x86-64 and
AArch64), a mask table instead of `(1 << n) - 1` (3% slower on JavaScript), batches of 4–16
(5–10% faster on Apple M-series, 1–4% slower on Zen 4). libzstd's double-symbol Huffman tables
came after ("zstd double-symbol Huffman tables" below).

**zstd literals** (2026-11-20, output changes): the encoder keeps a block's literals raw unless
Huffman coding saves more than 2 bytes plus 1/64 of them, and never Huffman-codes fewer than 64,
as libzstd does (`ZSTD_minGain`, `LITERAL_NOENTROPY`). Raw literals decode several times faster:
on the certificate chains our own frames (the ones TLS certificate compression sends) decoded at
870–965 MB/s, under half the speed of libzstd's frames, because the Huffman tables saved 4–17
bytes. Same quiet host, CPU 2, both builds alternated twice, decoding each encoder's own output
with akio-zstd: the 2.7 KB chain 2,426–2,862 MB/s (was 873–915) and 8–17 bytes larger, the 4.1 KB
chain 2,133–2,257 MB/s at levels 1 and 3 (was 924–965) and 4–12 bytes larger (level 19 already
raw); JSON, HTML and JavaScript byte-identical, Silesia 0.004% larger (2,672 and 2,834 bytes at
levels 1 and 3).

**zstd double-symbol Huffman tables** (2026-11-20, no API change, output unchanged). For a
four-stream literals section that libzstd's `HUF_selectDecoder` would decode with its
double-symbol table (by its timings per size and compression ratio: from about 4.5–6.7 KB of
literals at the ratios of the HTTP payloads), the decoder builds one from the single-symbol table
(11 bits, 12 for a 12-bit code; an entry holds one symbol, or two when the next code fits in the
bits left) and decodes one or two symbols per lookup, writing two bytes and moving on by one or
two; the table stays with the per-thread decoder (16 KB more). The streams then move apart and
run out at different times (their codes take more or fewer bits), so when one stops the others
go on together, three, two, then one; finishing them one by one had left up to 12% of a stream's
symbols to a serial loop. Literal decoding alone (JavaScript, JSON and HTML literals, 16–60 KB,
CPU 2): 0.52–0.53 ns per byte → 0.41–0.45 on Zen 4 (13–21% faster), JavaScript literals
0.62–0.65 → 0.40–0.41 on Apple M-series (35–37%); building the table costs 0.4–0.6 µs on Zen 4,
so it pays from about 5–10 KB, in line with libzstd's rule. End to end, same quiet host, both builds (`6154345c` and this) alternated twice,
best of each: JSON +2.5–3.0% (3,094–3,489 → 3,176–3,594 MB/s), JavaScript +1.6–2.5%, HTML +1.6%,
Silesia level 19 +1.4%, level 3 unchanged and level 1 −0.8% (929 → 922 MB/s); libzstd's time
over ours on JavaScript 1.34–1.40× (1.36–1.42× for the old build in the same run). On x86-64
without BMI2 the single-symbol loop already runs at about 4.5 instructions per cycle with 5
instructions per symbol, so the double table gains less there than on Apple M-series. Tried and dropped: a 17-byte
output window per stream and round (more live values than x86-64's 16 registers: spilled, no
gain; positions in the one literals buffer instead), the symbols of a round gathered in a
register and stored once (8–20% slower).

**Compression** (output changes; round trips, the C libraries decoding our output in every cell
above, the crates' CLI interop tests and the round-trip fuzz targets check it): zstd levels 1–2
use libzstd's `fast` match finder (6-byte hash, its search strength) and 3–4 `double_fast`
instead of hash chains with lazy matching, Huffman codes start from a plain Huffman code and fall
back to package-merge only when it is too deep, and literals and sequences are written through a
64-bit accumulator flushed bytewise: 2.1–3.2× faster, now 1.6–2.6× libzstd's time (was 4.2–6.8×).
Sizes are within −3…+2% of libzstd's at levels 1 and 3; level 1 is 2.6% smaller than before on
Silesia, level 3 1.4% larger on Silesia and 1–7% larger on the HTTP payloads (it was a lazy
chain search, better than libzstd's level 3). Brotli levels 0–6 keep the last positions of each
hash in a bucket instead of chains (Google's `H2`..`H6`: the same candidates in one cache line,
5-byte hashes at 5–6), levels 2–4 look at as many candidates as Google's (level 4: 4, was 16),
the distance ring has quick rejects, data that does not compress is skipped through as Google's
encoder does, contexts with fewer than 32 literals start out clustered together, and below
level 10 the context map is kept on the clustering's estimate instead of writing each meta-block
three times: Silesia 3.4× (q4), 2.4× (q5) and 2.6× (q6) faster, now 1.7–2.2× libbrotli's time
(was 4.6–5.8×); HTTP payloads 1.0–1.9× faster at q4–q6, a 4 KB chain 40× at q5–q6 (no
clustering below 4096 literals: 3% larger). Sizes at q5–q6 are 0.4–1.2% smaller on Silesia and
JSON, 0.7–0.8% larger on HTML and JavaScript and 2–3% larger on the certificate chains; q4 is
1–9% larger than before and now about libbrotli's q4 size (+0.2% on JSON, 0.3–3% smaller on the
rest; it had looked at four times Google's candidates). Level 11 and zstd level 19 are
unchanged in speed (0.7× and 1.3× the C libraries' speed on Silesia) and stay 3–11% (brotli 11)
and 1–8% (zstd 19) larger than the reference encoders' output, which use block splitting,
static-dictionary references and optimal parsing (`btultra2`) that these encoders do not have
(since then: static-dictionary references and optimal parsing, see "Streaming, dictionaries and
ratios" below).

### Streaming, dictionaries and ratios (ADR-069, same-run A/B, CPU 2, 2026-11-21)

Same quiet host (`quiet.sh`), `tools/codec-bench` built (codegen-units 1, thin LTO) against main
(`57696b6b`, "before") and this branch, run alternately in one session pinned to CPU 2.

**Decoding** (the C library's stream decoded by ours, levels 1/3/19 zstd and 1/5/11 brotli on the
five HTTP payloads and the first 20 MB of Silesia, best of two alternated rounds each): zstd
−1.8…+3.1% per cell (JSON −0.8…−1.8%, JavaScript +1.5…+3.1%, Silesia +0.2…+0.7%), brotli
−2.2…+4.9% (certificate chains −0.7…−2.2%, JavaScript +3.3…+4.9%, Silesia +0.1…+0.9%).
Single cells move by about ±2% between rounds. Small streams were checked again with a dedicated
loop (one-shot decoding of the C libraries' streams of both certificate chains at zstd levels 1
and 3 and brotli 1, 5 and 11, plus zstd level 1 HTML; three or four alternated rounds, best of
each), built with the benchmark's profile and with the workspace's default release profile (16
codegen units): zstd −1.1…−0.3% (benchmark profile) and +1.3…+2.3% (default; 2.7 KB chain level
1: 3,301 → 3,343 ns), brotli +0.7…+2.0% and −0.0…+1.6% (2.7 KB chain level 5: 7,211 → 7,357 ns
and 7,263 → 7,279 ns), that is at most about 0.15 µs per certificate chain. The brotli residual
is the resumable header reader (a meta-block header read unit by unit); reading a context map's
entries in one unit in the one-shot instantiation took the default profile from +1.0…+1.9% to
this. The streaming decoders share the one-shot decoders' code (the brotli command loop and
header reader are `const STREAM: bool` generics whose one-shot instantiation compiles the
checkpoints out). A first run of this check compared base with base: both checkouts are members
of a workspace at the same relative paths, so cargo gave their crates the same artifact names in
the shared target directory and took the newer base build as fresh; the branch's sources had to
be touched.
One regression was found and fixed on the way: reading a Huffman table through the dictionary
loader's two-step path (weights, then table) made zstd level 1 on the 2.7 KB chain 5.6% slower
(Huffman literals in a tiny frame); the decoder reads tables in one step again.

**zstd levels 16 and 19** (sizes: before → now / libzstd 1.5.7; compression MB/s: before → now
/ libzstd; one call per cell):

| Corpus | Level | Size before → now / C | Compress MB/s before → now / C |
|---|---:|---|---|
| Silesia, first 20 MB | 16 | 6,188,665 → 5,822,635 / 5,946,994 | 10.8 → 6.6 / 14.6 |
| Silesia, first 20 MB | 19 | 6,160,823 → 5,785,046 / 5,723,399 | 7.1 → 3.5 / 5.5 |
| JSON (655 KB) | 16 | 47,113 → 45,122 / 47,463 | 30.4 → 6.5 / 18.6 |
| JSON (655 KB) | 19 | 46,894 → 44,386 / 44,267 | 25.3 → 3.7 / 4.3 |
| HTML (45 KB) | 16 | 7,179 → 6,996 / 6,984 | 62.0 → 7.7 / 9.6 |
| HTML (45 KB) | 19 | 7,173 → 6,985 / 6,967 | 57.2 → 5.3 / 3.9 |
| JS (92 KB) | 16 | 20,729 → 20,212 / 20,132 | 29.4 → 9.1 / 11.7 |
| JS (92 KB) | 19 | 20,726 → 20,190 / 20,102 | 26.6 → 6.9 / 5.6 |
| cert chain (2.7 KB) | 16 | 1,736 → 1,725 / 1,702 | 52.7 → 13.4 / 15.8 |
| cert chain (2.7 KB) | 19 | 1,736 → 1,724 / 1,701 | 50.7 → 10.3 / 11.0 |
| cert chain (4.1 KB) | 16 | 2,563 → 2,546 / 2,535 | 55.6 → 14.2 / 15.8 |
| cert chain (4.1 KB) | 19 | 2,563 → 2,545 / 2,531 | 58.6 → 10.9 / 12.0 |

Level 19 is now 0.3–1.4% larger than libzstd's (was 1.3–7.6%), at 0.6–1.4× its speed; level 16
is smaller than libzstd's on Silesia and JSON. The old levels 16–19 were lazy hash-chain parsers,
so the speed drop is the cost of optimal parsing, as in libzstd. The first optimal parser took
its candidates from the hash chains: JSON level 19 came out at 44,588 bytes and 0.8 MB/s (30×
slower than before), the long chains of near-equal candidates taking 75–85% of the time, and
level 16, priced from the predefined distributions in every block, was 3.7% *larger* than before
on Silesia (6,418,358). Binary trees of suffixes (libzstd's `bt` match finder) cut the candidate
search on JSON from about 630 to 80 ms with better candidates (44,386), and carrying the symbol
statistics from block to block brought level 16 on Silesia to 5,822,635.

**brotli levels 10 and 11** (static dictionary references; sizes before → now / libbrotli 1.2.1;
compression MB/s before → now):

| Corpus | Level | Size before → now / C | Compress MB/s before → now |
|---|---:|---|---|
| Silesia, first 20 MB | 10 | 5,820,990 → 5,821,005 / 5,384,216 | 1.8 → 1.6 |
| Silesia, first 20 MB | 11 | 5,599,939 → 5,599,939 / 5,348,162 | 0.7 → 0.6 |
| JSON (655 KB) | 10 | 44,598 → 43,755 / 43,022 | 2.1 → 1.4 |
| JSON (655 KB) | 11 | 43,638 → 42,754 / 41,813 | 0.6 → 0.5 |
| HTML (45 KB) | 10 | 6,780 → 6,227 / 6,220 | 3.7 → 1.4 |
| HTML (45 KB) | 11 | 6,739 → 6,202 / 6,048 | 2.0 → 1.1 |
| JS (92 KB) | 10 | 20,203 → 19,617 / 19,655 | 4.9 → 1.9 |
| JS (92 KB) | 11 | 19,936 → 19,252 / 19,077 | 3.0 → 1.5 |
| cert chain (2.7 KB) | 10 | 1,701 → 1,648 / 1,620 | 10.2 → 4.7 |
| cert chain (2.7 KB) | 11 | 1,693 → 1,640 / 1,615 | 6.3 → 3.6 |
| cert chain (4.1 KB) | 10 | 2,517 → 2,460 / 2,442 | 2.4 → 2.3 |
| cert chain (4.1 KB) | 11 | 2,515 → 2,454 / 2,430 | 2.2 → 2.0 |

Level 11 is now 0.9–4.7% larger than libbrotli's (was 3.5–11.4%); the gap left is mostly
Silesia's mixed binary data, where Google's block splitting pays (since then: block splitting, see
"Brotli block splitting" below). Silesia gains almost nothing
from the dictionary's words (two bytes on a 2 MB prefix; 5 MB of repeated HTML at a 4 MiB window
shrinks from 6,976 to 6,439 bytes, so the references work at every window). Searching the
dictionary at every position halves the speed on text. Levels below 10 are unchanged.

### Compressed streamed responses (ADR-074, same-run A/B, 2026-11-22)

Measured on gpu51 under `quiet.sh` with `tools/bench/stream-compress.sh` (`stream-bench`
example): `base` is main at `04a32fb5` (streamed responses never compressed), `off` this branch
without `Compress::stream`, `identity` with it but a client that accepts no coding, `gzip` /
`zstd` / `br` with it and a client that accepts only that coding (`StreamCompress` defaults:
gzip 1, zstd 1 with window log 17, brotli 4 with window bits 18). Server on CPUs 0–3 (4 threads,
epoll), `h2load --h1` with 64 connections and 8 threads on CPUs 4–11, 3 alternating rounds of
5 s, a fresh server per run; medians. CPU is the server's (user + system) per response. Both
builds in separate target directories.

| Response | Variant | Responses/s | vs base | Server CPU per response | Body bytes |
|---|---|---:|---:|---:|---:|
| 16 SSE events of ~83 B, a write each | base | 235,010 | 1.000 | 17.1 µs | 1,327 |
| | off | 234,817 | 0.999 | 17.1 µs | 1,327 |
| | identity | 235,879 | 1.004 | 17.0 µs | 1,327 |
| | gzip | 172,918 | 0.736 | 23.2 µs | 471 |
| | zstd | 91,597 | 0.390 | 43.8 µs | 446 |
| | br | 31,488 | 0.134 | 127.4 µs | 347 |
| 16 writes of 16 KiB of generated HTML | base | 66,515 | 1.000 | 60.3 µs | 260,989 |
| | off | 67,268 | 1.011 | 59.5 µs | 260,998 |
| | identity | 65,895 | 0.991 | 60.8 µs | 260,993 |
| | gzip | 14,217 | 0.214 | 282.2 µs | 45,799 |
| | zstd | 8,263 | 0.124 | 486.0 µs | 16,038 |
| | br | 2,382 | 0.036 | 1,684.2 µs | 14,171 |

Server memory per held server-sent-events stream: RSS growth of the server divided by 1,000
streams held open by `stream-bench hold` (each stream's events written by a producer thread
while less than 16 KiB is queued, then the stream idles):

| Events written | base | off | gzip | zstd | br |
|---|---:|---:|---:|---:|---:|
| 3 | 1.2 KiB | 1.5 KiB | 148 KiB | 112 KiB | 424 KiB |
| 6,000 (about 500 KB) | 2.6 KiB | 2.5 KiB | 268 KiB | 324 KiB | 1,106 KiB |

**Answers.** With `stream` unset nothing changes: streamed responses run at main's speed within
the rounds' spread (±1%; the 256 KiB case moves up to ±4% between rounds in every variant). Turned
on, the server's CPU becomes the limit: about 6 µs (gzip), 27 µs (zstd) and 110 µs (brotli) more
per 16-event response, and 0.93 GB/s, 0.54 GB/s and 0.16 GB/s of input per core on bulk HTML,
for 35%, 34% and 26% of the event bytes and 18%, 6.1% and 5.4% of the HTML. Brotli pays
a meta-block per flushed write and about 70 µs of setup per stream (the follow-up in ADR-074); for
high-rate event streams zstd or gzip are the cheaper codings. Memory per idle stream is the
encoder's window and tables: 0.15–0.42 MiB right after the first events (zeroed tables are
not resident until used) and 0.26–1.1 MiB once a window of output has gone through, against
about 2.5 KiB for an uncompressed stream. A counting allocator gives the allocated sizes
(ADR-074 section 4: 320, 476 and 1,336 KiB in steady state); the RSS is lower because parts of
the tables are never touched. akio-brotli's new slide threshold took brotli 4 with window bits
18 from 2,032 to 1,336 KiB allocated per stream.
### Brotli streaming encoder: fixed costs (ADR-074 update, same-run A/B, 2026-11-22)

Main at `7e4db2d9` ("base") against this change ("new"), both with akio-brotli's
`stream-cost` example (the base copy added to main's tree), built in separate target
directories on gpu51 and run alternately under `quiet.sh` pinned to CPU 2, 3 rounds of 1 s per
measurement; medians (the rounds were within 2% of each other). *event*: a flushed write of an
87-byte server-sent event on a stream past its first 256 events; *setup*: a new stream, one
flushed event and the end; *16 events*: a new stream, 16 flushed events and the end (as
`stream-bench`'s `/sse`); *16 x 16 KiB*: a new stream, 16 flushed writes of 16 KiB of
generated HTML and the end (`/bulk`); *HTML*: input MB/s of 16 KiB flushed writes on one long
stream; memory is allocated bytes (a counting allocator).

| Quality, window bits | event | allocations / event | setup | 16 events | 16 x 16 KiB | HTML MB/s | after 3 events | after 30,000 |
|---|---|---|---|---|---|---|---|---|
| 1, 18 | 4.53 → 2.23 us | 62.9 → 37.2 | 11.0 → 5.3 us | 110.6 → 53.4 us | 1,055 → 954 us | 250 → 277 | 385 → 4 KiB | 1,041 KiB both |
| 4, 18 (default) | 4.03 → 1.96 us | 49.3 → 32.4 | 13.5 → 5.3 us | 119.5 → 57.8 us | 1,681 → 1,619 us | 158 → 172 | 641 → 6 KiB | 1,297 KiB both |
| 4, 16 | 5.52 → 2.43 us | 68.5 → 35.6 | 13.4 → 5.4 us | 117.1 → 57.2 us | 1,708 → 1,568 us | 152 → 165 | 641 → 6 KiB | 805 KiB both |
| 5, 18 | 3.18 → 1.88 us | 37.0 → 30.0 | 27.0 → 5.6 us | 130.8 → 58.9 us | 2,279 → 2,251 us | 106 → 113 | 2,177 → 18 KiB | 2,833 KiB both |
| 9, 18 | 9.60 → 8.37 us | 36.2 → 30.0 | 21.8 → 5.3 us | 125.6 → 59.3 us | 9,538 → 10,343 us | 18.8 → 18.5 | 1,537 → 9 KiB | 2,193 KiB both |
| 9, 16 | 8.49 → 6.03 us | 58.6 → 33.6 | 15.0 → 5.3 us | 120.0 → 58.7 us | 7,981 → 8,418 us | 30.1 → 29.4 | 769 → 9 KiB | 933 KiB both |
| 11, 18 | 86.3 → 82.7 us | 106.8 → 68.8 | 46.9 → 26.8 us | 537 → 463 us | 366.0 → 365.6 ms | 0.70 both | 1,537 → 9 KiB | 2,193 KiB both |

Output bytes per event, per response and per HTML byte are the same in both columns (19.1 bytes
per event at quality 4; the 16 x 16 KiB responses within 5 bytes of 13,501). Quality 9's 16 x
16 KiB case is 5-8% slower: there the time is the chain search (`Encoder::find`, 89%), whose
machine code is the same in both binaries (0xc5e bytes) at another alignment (64 bytes in base,
16 here); the new binary runs as many instructions per response with about a third more branch
misses, and at window 16, where both build the same tables from the first write, the gap is
there too. Run again on CPU 7 (not quiet) the two are equal (10,084 and 10,072 us).

**HTTP** (`tools/bench/stream-compress.sh` with `VARIANTS="identity base-br br base-zstd zstd"`,
`base-br` / `base-zstd` being main's `stream-bench` with `Compress::stream`; otherwise as in
"Compressed streamed responses" above: server on CPUs 0-3, `h2load --h1` with 64 connections,
3 rotating rounds of 5 s, medians; server CPU per response):

| Response | base-br | br | base-zstd | zstd | identity |
|---|---:|---:|---:|---:|---:|
| 16 SSE events, responses/s | 32,466 | 59,349 (1.83x) | 92,174 | 94,431 | 235,967 |
| CPU per response | 123.5 us | 67.5 us | 43.5 us | 42.5 us | 17.0 us |
| body bytes | 347 | 347 | 446 | 446 | 1,327 |
| 16 x 16 KiB HTML, responses/s | 2,371 | 2,548 (1.07x) | 8,330 | 8,382 | 67,240 |
| CPU per response | 1,694.6 us | 1,575.6 us | 481.4 us | 478.9 us | 59.6 us |
| body bytes | 14,170 | 14,171 | 16,037 | 16,037 | 260,992 |

Server memory per held server-sent-events stream (RSS growth / 1,000 streams), two runs:

| Events written | base-br | br | zstd |
|---|---:|---:|---:|
| 3 | 424 / 424 KiB | 9.0 / 9.0 KiB | 112 / 112 KiB |
| 6,000 | 1,147 / 1,007 KiB | 1,165 / 1,112 KiB | 370 / 396 KiB |

**Answers.** A flushed brotli write of a small event costs half what it did (2 us at the
default quality 4, against zstd's 0.27 us) and a stream's setup 5 us instead of 13-47 us,
because the prefix codes are built over the symbols used and the match tables start at a few
KiB instead of the level's full size; over HTTP that is 56 us less server CPU per 16-event
response, 1.83x the responses per second, and 9 KiB per stream that has sent a few events
instead of 424 KiB. Bulk HTML gains 7% (less work per meta-block's codes). Streams that run
past a window hold what they held (the allocated size is the same; the RSS of 1,000 streams
moves by ±10% between runs). Ratios are unchanged: one-shot output is bit-identical at every
level (hashes of every level's output over the test vectors and generated corpora), and
streamed output moves by +0.00..0.11% on the round-trip corpus (windows 2^16..2^22), by 0 bytes
on these HTTP bodies.

### Brotli block splitting (ADR-069 note, same-run A/B, CPU 2, 2026-11-22)

`tools/codec-bench brotli` built from main (`04a32fb5`, "before") and the block-splitting branch
in separate target directories, run one after the other under `quiet.sh` pinned to CPU 2; the
corpus regenerated by `corpus.sh` (`SILESIA=1`; the first 20 MB of this Silesia tar are x-ray and
part of nci, the JSON is 682 KB). Encode MB/s at levels 10 and 11 are from one call; levels 1-9
are the best of two alternated rounds after the all-levels pass.

**Levels 10 and 11** (sizes before → now / libbrotli 1.2.1; compression MB/s before → now /
libbrotli; decoding our own stream, MB/s, before → now):

| Corpus | Level | Size before → now / C | Compress MB/s before → now / C | Decode own MB/s |
|---|---:|---|---|---|
| Silesia, first 20 MB | 10 | 5,821,006 → 5,454,813 / 5,410,681 | 1.6 → 1.1 / 1.8 | 506 → 466 |
| Silesia, first 20 MB | 11 | 5,599,941 → 5,104,415 / 5,346,776 | 0.6 → 0.4 / 1.0 | 555 → 436 |
| JSON (682 KB) | 10 | 44,285 → 43,766 / 43,401 | 1.4 → 1.4 / 5.3 | 2,167 → 2,029 |
| JSON (682 KB) | 11 | 43,199 → 42,706 / 42,158 | 0.5 → 0.5 / 1.4 | 2,338 → 2,334 |
| HTML (45 KB) | 10 | 6,337 → 6,335 / 6,331 | 1.4 → 1.3 / 4.7 | 1,136 → 1,079 |
| HTML (45 KB) | 11 | 6,312 → 6,229 / 6,153 | 1.1 → 1.0 / 1.6 | 1,367 → 1,112 |
| JS (92 KB) | 10 | 19,617 → 19,617 / 19,655 | 1.9 → 1.8 / 4.4 | 843 → 850 |
| JS (92 KB) | 11 | 19,252 → 19,270 / 19,077 | 1.5 → 1.4 / 1.6 | 862 → 882 |
| cert chain (2.7 KB) | 10 | 1,648 → 1,648 / 1,620 | 4.7 → 4.5 / 1.8 | 372 → 373 |
| cert chain (2.7 KB) | 11 | 1,640 → 1,640 / 1,615 | 3.6 → 3.3 / 1.1 | 374 → 373 |
| cert chain (4.1 KB) | 10 | 2,460 → 2,460 / 2,442 | 2.3 → 2.2 / 2.2 | 457 → 454 |
| cert chain (4.1 KB) | 11 | 2,454 → 2,454 / 2,430 | 2.0 → 1.9 / 1.3 | 458 → 457 |

Level 11 is now 4.5% *smaller* than libbrotli's on the Silesia part (was 4.7% larger) and
0.9-1.3% larger on the HTTP payloads (was 0.9-2.6%); level 10 went from +7.6% to +0.8% on
Silesia. Most of the Silesia gain is x-ray, binary data whose literal statistics change from
region to region: block splitting alone took level 11 from 5,599,941 to 5,469,427, and pricing
level 11's second parse pass by literal block type (each literal costed by the histogram of the
block type its position falls in after splitting the first pass's literals, instead of one
histogram for the whole block) from there to 5,104,415. That pricing made no difference on text
(JSON, HTML) and costs 18 bytes on the JavaScript file. Meta-blocks of up to twice the window at
10 and 11 (parsed in 256 KiB blocks as before) gave JSON its gain. Certificate chains are below
the 8 KiB from which the full splitter runs and come out unchanged at unchanged speed (the
first version split them too: 2.7× slower, never smaller). The slowdown on Silesia is the
splitter's clustering of thousands of blocks and contexts (Google's algorithm, computing the
cost of every pair) plus, at 11, a second splitter run per parse block.

**Levels 4..=9**: Silesia 0.75% smaller at level 4 (6,799,956 → 6,748,955;
libbrotli 7,323,774) and 0.16-0.18% at 5, 6 and 9, at 12% (level 4), 6%, 3% and 1% lower
speed (69.5 → 60.9, 44.5 → 42.0, 32.8 → 31.7, 6.5 → 6.4 MB/s). The HTTP payloads are not
split (their block types would save less than 1% of a meta-block) and come out byte-identical:
JSON and JavaScript (above the 64 KiB from which the greedy split runs) at 1-3% and 1-6% lower
speed (the literals' split is computed, then dropped), HTML and the certificate chains at
unchanged speed within the run's noise (HTML at level 4 varied between 147 and 169 MB/s in
both builds). On a 6 MB mix of 500 KB from each Silesia file levels 4, 5, 6 and 9 are 4.4%,
3.2%, 3.3% and 3.0% smaller (2,521,229 → 2,411,183 at level 4). Level 1 is unchanged, its
speed within 1%. A first version split every meta-block of 1024 literals or more and wrote
block switches through cursors also when there were none: level 1 was 6-12% slower and levels
4-6 15-25% slower on the small HTTP payloads; the writer now has a loop without cursors, the
greedy split needs 64 KiB and must save 1% of the meta-block, and it looks at the literals
first.

**Decoding**: the decoder is unchanged; it decodes libbrotli's streams at the same speed as
before in this run (all cells within ±2% except noise on single cells). Our own streams with
block types decode like libbrotli's do: the Silesia streams 8-22% slower than before (436-466
MB/s; libbrotli's level 11 stream decodes at 511), HTML at level 11 19% slower (block switches
and more prefix codes in a 45 KB stream: 1,112 MB/s, libbrotli's stream 1,131), JSON and
JavaScript within -6..+2%.

Tried and dropped: a context mode per literal block type at 10 and 11 (chosen by clustering
each type's contexts: -0.3% on a mixed file, +0.2% on x-ray), sliding-window literal costs
for the parse (Google's `BrotliEstimateBitCostsForLiterals`: no difference), forcing the
clustering batches down to 16 clusters (no faster in a noisy run, slightly larger), the full
splitter at the middle levels (-5% on mixed data but 5× slower at level 5).

### Brotli shared dictionaries: decoding without one (ADR-069 note, same-run A/B, CPU 2, 2026-11-22)

RFC 9841 shared dictionaries had been left out because they change the static-dictionary path
of the decoder's hot loop. `tools/codec-bench brotli` built from main (`7e4db2d9`) and the
shared-dictionary branch in separate target directories, 4 alternating rounds each under
`quiet.sh`, pinned to CPU 2 (`BENCH_ENC=0`, levels 1, 5, 9, 11); medians of the 4 rounds,
branch / main. Corpus from `corpus.sh` (HTTP payloads and certificate chains) plus the first
20 MB of the Silesia tar (x-ray, part of nci; fetched from a mirror of the corpus's files).
"C stream" decodes libbrotli's output, "own" our encoder's; libbrotli's own decoder in the same
runs is the noise control.

| File | Decode C stream, MB/s at q1 / q5 / q9 / q11 (main) | Ratio C stream | Ratio own | Control (libbrotli) |
|---|---|---|---|---|
| metadata.json (682 KB) | 1812 / 2330 / 2535 / 2141 | 1.007 / 0.994 / 0.978 / 0.999 | 1.002 / 0.991 / 1.008 / 1.009 | 0.997..1.005 |
| page.html | 1209 / 1298 / 1319 / 1125 | 0.990 / 0.992 / 0.996 / 0.998 | 0.992..1.002 | 0.992..1.000 |
| search.js | 852 / 978 / 1006 / 856 | 0.993..1.009 | 0.993..1.002 | 1.005..1.015 |
| github.com chain | 353 / 367 / 367 / 364 | 0.991..0.998 | 0.992..0.999 | 1.001..1.007 |
| wikipedia.org chain | 405 / 447 / 455 / 458 | 0.990..0.997 | 0.990..0.996 | 0.999..1.003 |
| Silesia, first 20 MB | 603 / 594 / 652 / 510 | 1.006 / 0.999 / 0.999 / 1.001 | 1.004 / 1.006 / 1.013 / 1.003 | 0.996..1.001 |

Geometric mean over the 24 cases: 0.996 (C streams), 0.999 (own streams); the static
reference path is out of the loop and the loop itself did not change, so this is within the
run-to-run spread (the control moves 0.992..1.015). Decoding with a raw dictionary takes the
same code.

### Brotli streaming encoder: cost per flushed write, second pass (ADR-074 update, same-run A/B, 2026-11-22)

Main at `b789624f` ("base") against this change ("new"), built in separate target directories
on gpu51 and run alternately under `quiet.sh` pinned to CPU 2: akio-brotli's `stream-cost`
example, 3 rounds of 1 s per measurement (medians; columns as in "fixed costs" above),
`tools/codec-bench brotli` (2 rounds, best of each) and `tools/bench/stream-compress.sh` with
`VARIANTS="base-br br"` (3 rotating rounds of 5 s, medians).

| Quality, window bits | event | allocations / event | setup | 16 events (bytes) | 16 x 16 KiB | HTML MB/s | after 3 events | after 30,000 |
|---|---|---|---|---|---|---|---|---|
| 1, 18 | 2.25 → 1.06 us | 37.2 → 0.8 | 5.34 → 5.74 us | 53.6 → 31.5 us (456 → 438) | 950 → 915 us | 279 → 290 | 4 → 19 KiB | 1,041 → 1,056 KiB |
| 4, 18 (default) | 1.98 → 1.07 us | 32.4 → 0.2 | 5.33 → 5.75 us | 56.5 → 35.0 us (438 → 405) | 1,621 → 1,501 us | 173 → 177 | 6 → 21 KiB | 1,297 → 1,312 KiB |
| 4, 16 | 2.45 → 1.20 us | 35.6 → 0.4 | 5.41 → 5.71 us | 57.6 → 34.9 us (427 → 424) | 1,572 → 1,541 us | 164 → 168 | 6 → 21 KiB | 805 → 820 KiB |
| 5, 18 | 1.83 → 1.18 us | 30.0 → 0.0 | 5.67 → 6.00 us | 58.8 → 36.2 us (436 → 438) | 2,225 → 2,201 us | 114 → 116 | 18 → 33 KiB | 2,833 → 2,848 KiB |
| 9, 18 | 8.36 → 7.76 us | 30.0 → 0.0 | 5.27 → 5.66 us | 58.4 → 35.5 us (428 → 424) | 10,366 → 9,492 us | 18.4 → 19.0 | 9 → 24 KiB | 2,193 → 2,208 KiB |
| 9, 16 | 6.18 → 5.05 us | 33.6 → 0.3 | 5.22 → 5.73 us | 57.6 → 35.4 us (448 → 445) | 8,442 → 7,766 us | 29.4 → 30.9 | 9 → 24 KiB | 933 → 948 KiB |
| 11, 18 | 83.5 → 80.8 us | 68.8 → 36.2 | 27.2 → 25.9 us | 472 → 443 us (396 → 397) | 368.9 → 366.3 ms | 0.7 both | 9 → 24 KiB | 2,193 → 2,208 KiB |

Bytes per event (19.1 at quality 4) and per HTML byte are the same; a 16-event response is up to
7.5% smaller where a kept code is cheaper than the next event's own. Every stream holds 15 KiB
more (the reused buffers) and its setup costs 0.3-0.4 us more (allocating them). Quality 11's
row is from a second run with the final code: in the first, the custom word search inlined into
the optimal parse's loop had made it 2-3% slower on x86-64 (3% more instructions); out of the
loop it is 0.7% faster than main.

**One-shot** (`codec-bench`, the first 20 MB of the Silesia tar and the HTTP payloads at
levels 1, 4, 5, 6, 9; the HTTP payloads at 10 and 11): every output has the same size (and, by
the hashes of every level's output over the test vectors and generated corpora, the same bytes).
Compression MB/s new / base: geometric mean 1.007 (0.987..1.040, HTML +3.3..4.0% at levels 4-6);
decompression 0.994 (0.978..1.008; the JSON and JavaScript payloads -1.1..2.2%, Silesia
-0.3..0.9%), only the header's distance code reading having changed (large windows).

**HTTP** (server CPUs 0-3, `h2load --h1` 64 connections; server CPU per response):

| Response | base-br | br |
|---|---:|---:|
| 16 SSE events, responses/s | 61,549 | 86,572 (1.41x) |
| CPU per response | 65.2 us | 46.3 us |
| body bytes | 347 | 347 |
| 16 x 16 KiB HTML, responses/s | 2,569 | 2,636 (1.03x) |
| CPU per response | 1,561.9 us | 1,523.0 us |
| body bytes | 14,170 | 14,171 |

**Answers.** A flushed brotli write of a small event costs about half what it did (1.07 us at
the default quality 4, from 1.98; zstd 0.27 us): the prefix codes are built from the used
symbols alone (bit sets of the symbols, canonical codes, run-length smoothing and code length
runs all in time proportional to them) and a stream reuses its buffers, so a meta-block
allocates nothing. Sending the stream's kept code again where it costs no more bits saves its
construction for most insert-and-copy and distance codes of an event stream (and bytes on short
ones); a precomputed or static code would save the same time, but brotli has no implicit
codes, so it would still be described in every meta-block (not tried). Over HTTP a 16-event server-sent-events response costs 19 us less server CPU (1.41x
responses per second).

### Brotli: custom word lists in the encoder (ADR-079, 2026-11-22)

`compress_with_shared_dictionary` at levels 10 and 11 now searches a serialized dictionary's
custom words under their transforms (before: its LZ77 prefix only). The dictionaries of the
libbrotli cross-check (`tools/interop/brotli-shared/run.sh`, built from alice29.txt: `words`,
128 words per length 4..16 with brotli's transforms; `transforms`, the same words with 13 custom
transforms and a 1 KiB prefix; `context`, two word lists and brotli's own chosen by literal
context; `prefix`, a 4 KiB prefix only). Bytes; libbrotli 1.2.1 built with
`BROTLI_EXPERIMENTAL` at quality 11 for reference; every stream of ours decodes with libbrotli.

| Dictionary | First 20,000 bytes, level 11: before → now | libbrotli q11 | All of alice29.txt (152,089 bytes), level 11: now | libbrotli q11 |
|---|---|---:|---:|---:|
| words | 7,692 → 6,890 (-10.4%) | 6,885 | 46,332 | 46,188 |
| transforms | 7,609 → 7,054 (-7.3%) | 7,059 | 46,591 | 46,396 |
| context | 7,692 → 6,867 (-10.7%) | 6,866 | 45,896 | 45,933 |
| prefix | 6,939 (unchanged) | 6,929 | 45,125 | 45,007 |

Level 10 on the first 20,000 bytes: words 7,802 → 7,044, transforms 7,729 → 7,209, context
7,802 → 7,018. A dictionary's index is built on first use: 0.5 ms for 1,600 words under 13
transforms, 4-5 ms under brotli's 121 (Apple M-series laptop). Levels 0..9 do not search static
words and are unchanged.

### Brotli: encoder write cost (same-run A/B, CPU 2, 2026-11-23)

Main at `631d7e27` ("before") against this change ("now"), `tools/codec-bench brotli` and
akio-brotli's `stream-cost` example built in separate target directories on gpu51 and run
alternately under `quiet.sh`, pinned to CPU 2: two rounds of `codec-bench` (`BENCH_DEC=0`, the
encoders only; libbrotli 1.2.1 in the "now" runs) on the HTTP payloads and the whole Silesia tar
(212 MB, downloaded from a mirror of the corpus's files), best cell of the two; three rounds of
`stream-cost`, medians. **Output is bit-identical at every level**: every size below is the
same before and now, and FNV hashes of one-shot, dictionary and streamed output (windows 16, 18
and 22, flushes after 1 to 70,000 bytes) at levels 0..=11 over the HTTP payloads and a 2.4 MB mix
of the Silesia files match main's. Every cell's output is decoded by libbrotli (an assertion of
`codec-bench`).

Compression MB/s, before → now (× faster) / libbrotli; sizes unchanged:

| Corpus | Level 1 | Level 4 | Level 5 | Level 6 |
|---|---|---|---|---|
| Silesia (212 MB) | 111.3 → 143.1 (1.29) / 361.9 | 66.8 → 83.2 (1.25) / 133.0 | 40.7 → 50.2 (1.23) / 87.7 | 31.2 → 37.6 (1.21) / 75.8 |
| JSON (673 KB) | 372.4 → 450.6 (1.21) / 1,066 | 209.6 → 248.6 (1.19) / 330.0 | 157.5 → 183.2 (1.16) / 206.4 | 130.2 → 165.6 (1.27) / 186.4 |
| HTML (45 KB) | 245.7 → 311.7 (1.27) / 809.9 | 149.8 → 216.6 (1.45) / 271.8 | 74.3 → 89.5 (1.20) / 145.1 | 68.7 → 82.7 (1.20) / 130.8 |
| JS (92 KB) | 135.2 → 159.6 (1.18) / 555.6 | 90.3 → 107.6 (1.19) / 133.9 | 55.4 → 64.5 (1.16) / 91.5 | 50.4 → 58.5 (1.16) / 82.1 |
| cert chain (2.7 KB) | 63.2 → 76.6 (1.21) / 247.4 | 59.6 → 71.9 (1.21) / 85.5 | 57.7 → 70.4 (1.22) / 73.4 | 53.9 → 65.6 (1.22) / 71.0 |
| cert chain (4.1 KB) | 78.3 → 95.1 (1.21) / 293.3 | 73.8 → 89.3 (1.21) / 102.6 | 74.0 → 89.7 (1.21) / 92.0 | 69.9 → 85.2 (1.22) / 88.6 |

libbrotli's time over ours is now 1.15–1.33× at level 4 on the HTTP payloads (was 1.39–1.82×),
1.03–1.62× at 5 and 6 (was 1.24–1.95×), and 1.60× / 1.75× / 2.02× at levels 4 / 5 / 6 on Silesia
(was 1.99× / 2.15× / 2.43×). Level 1 is still 2.4–3.5× libbrotli's time: Google's level 1 is a
different, one-pass compressor (and 7–10% larger). Level 9 (hash chains, not touched) is within
−3…+6% (noise and code alignment; e.g. HTML 81.9 → 79.2, the 2.7 KB chain 62.9 → 66.0).

Streams (`stream-cost`, window 18; medians of three rounds, before → now):

| Quality | event | setup | 16 events | 16 × 16 KiB | HTML MB/s |
|---|---|---|---|---|---|
| 4 (default) | 1.062 → 1.011 us | 5.65 → 5.24 us | 34.65 → 33.73 us | 1,499.9 → 1,237.8 us | 176.3 → 203.0 |
| 1 | 1.076 → 1.022 us | 5.60 → 5.21 us | 31.45 → 29.59 us | 915.0 → 771.2 us | 289.7 → 326.6 |
| 5 | 1.181 → 1.201 us | 6.07 → 5.55 us | 36.61 → 34.99 us | 2,201.4 → 1,914.2 us | 117.2 → 117.8 |

What changed (all inside akio-brotli's encoder, no API change, still `#![forbid(unsafe_code)]`):

- Levels 0..=6 parse with a loop specialized per bucket size (1, 2, 4, 16, 32 entries; 4- or
  5-byte hashes as constants) that hashes a searched position once: the search enters the
  position into its bucket after looking at the bucket (as Google's `H5` / `H54`), instead of
  hashing it again when the next search enters the positions before it. Positions whose hash
  could still change (a stream's last bytes) are entered later, as before, so streams stay
  identical too. The tables, counters and limits live in locals for the whole parse.
- Bucket counters are bytes counting modulo 256 (64 KiB instead of 256 KiB at level 4); a slot
  never filled holds a sentinel position that ends the search, so no count of filled entries
  is kept.
- Match lengths within eight bytes take one comparison; the four ring distances are prefiltered
  by their first two bytes without a branch per distance.
- Insert and copy length codes in closed form (Google's formulas) and a direct short-distance
  check instead of a 16-entry search (verified against the tables for every length below 100,000
  and 200,000 random rings).
- The bit writer flushes eight bytes per 64 bits instead of four per 32.
- Literal context clustering (levels 5..=9) fetches its `n log n` table once per clustering, keeps
  histograms' used symbols inline instead of in a `Vec` each, and adds the costs of symbols of one
  histogram only without a branch (adding 0.0 keeps the sums exact).

Per flushed event the gain is small (5%): a few dozen positions of an event match the previous
events at every candidate, and the three prefix codes of the meta-block remain. Against akio-zstd
in the same run (levels 1 and 3, the middleware's stream default being zstd 1 and brotli 4),
brotli 4 still takes 2.3–3.7× zstd 1's time one-shot (HTML 216.6 vs 492.4 MB/s, JSON 248.6 vs
652.2, JavaScript 107.6 vs 393.6, Silesia 83.2 vs 301.5) and about 3.7× per flushed event (1.01
against 0.27 us, ADR-074's measurement): brotli's parse does more (lazy matching over four
ring distances and bucket candidates) for 11–16% smaller output.

Tried and not kept: an 8-bit tag per bucket entry from the first four bytes (as Google's
`H58` / `H68`, exact here because a tag mismatch cannot reach four bytes): 62–78% of candidates
pass it on these corpora and the tags' extra cache line per insert made level 5 16% slower.
Output-changing options measured: checking only the last two ring distances at levels 0..=4
(Google's quick hashers check one) is 4–7% faster for 0.0–0.3% larger output (JSON level 1
+0.29%), one distance 8–27% faster for up to +1.6%; entering only the last four periods of
run-like matches (Google's guard) made no difference in speed on these corpora. All left out to
keep the output bit-identical.

Fuzzing: `brotli_roundtrip` (52,213 runs) and `brotli_stream_roundtrip` (23,561 runs), 16 minutes
each with ASan and debug assertions on gpu51, seeded from `fuzz/corpus`: no finding.

### Codec micro benchmarks (`tools/codec-bench`, CPU 2, ns per operation)

A separate workspace, so httparse, loona-hpack, regex and the C libraries (brotlic-sys, zstd) stay
out of the libraries.

| Operation | akio | replaced crate |
|---|---:|---:|
| HTTP/1 request head, 1 header (ADR-225; was 62) | 55 | httparse 58 |
| HTTP/1 request head, browser-like, 11 headers (was 180) | 143 | httparse 167 |
| HTTP/1 response head, 7 headers (was 127) | 110 | httparse 114 |
| same browser-like request delivered in 16-byte reads (resumed vs re-parsed) | 1,766 | httparse 3,866 |
| HPACK decode, first request block, Huffman | 1,474 | loona-hpack 113,348 |
| HPACK decode, first request block, raw literals | 433 | loona-hpack 619 |
| HPACK decode, first response block, Huffman | 423 | loona-hpack 51,162 |
| HPACK decode, request block, all indexed | 255 | loona-hpack 306 |
| HPACK encode response, warm table | 72 | loona-hpack 284 |
| HPACK encode response, fresh table (only Huffman-codes) | 268 | loona-hpack 285 |
| route regexp `[0-9]+` on `1234567` (akio-regex since ADR-051; was 8.5) | 5.7 | regex 15.7 |
| route regexp `\d{4}-\d{2}-\d{2}` (was 11.9) | 7.6 | regex 17.0 |
| route regexp `[a-z0-9_-]{3,16}` on 14 chars (was 17.6) | 10.6 | regex 20.0 |
| compile `\d{4}-\d{2}-\d{2}` (builds the DFA; was 2,124) | 7,262 | regex 112,501 |

Message filter regexps (`codec-bench logregex`, `akio-regex`, unanchored search on an 86-byte log
line; 2026-11-19):

| Operation | akio | regex |
|---|---:|---:|
| `connection reset` (literal: `str::contains`) | 6.8 | 12.3 |
| `timeout\|refused\|unreachable`, no match | 92.7 | 16.0 |
| `(?i)CONNECTION (reset\|refused)` | 69.0 | 85.8 |
| `\b\d+ms\b` | 92.9 | 32.7 |
| `conn \d+\.\d+\.\d+\.\d+:\d+` | 35.4 | 35.2 |
| `timeout\|refused\|unreachable`, non-ASCII line, no match | 91.9 | 15.7 |
| `(?i)réinitialisée`, non-ASCII line | 81.6 | 55.7 |
| compile `connection reset` | 15,567 | 2,025 |
| compile `(?i)CONNECTION (reset\|refused)` | 25,529 | 56,690 |
| compile `\b\d+ms\b` | 99,455 | 39,273 |

The DFA runs at about 1 ns per character, ASCII or not; `regex` is faster where its SIMD literal
search applies. akio-log's `overhead` bench: `Filter::matches` costs 7.1 ns without a pattern and
107 ns with `/connection (reset|refused)` on a 72-byte message, formatting included.

Since M15-T13 (2026-12-08) states that most bytes leave unchanged, such as the start states of an
unanchored search, skip those bytes in a loop without the dependent table load. Same run against
`6080101e`, 5 alternating rounds on the benchmark host
([bench/results/log-regex-accel-2026-12-08](../bench/results/log-regex-accel-2026-12-08/report.md)), ns:

| Operation | before | after | regex |
|---|---:|---:|---:|
| `connection reset` | 7.4 | 6.9 | 12.2 |
| `timeout\|refused\|unreachable`, no match | 85.6 | 42.5 | 15.6 |
| `(?i)CONNECTION (reset\|refused)` | 63.5 | 36.5 | 83.0 |
| `\b\d+ms\b` | 85.6 | 63.3 | 32.4 |
| `conn \d+\.\d+\.\d+\.\d+:\d+` | 30.4 | 20.2 | 35.5 |
| `[ab]*a[ab]{12}c` (DFA capped) | 85.6 | 30.0 | 27.1 |
| `timeout\|refused\|unreachable`, non-ASCII line, no match | 85.9 | 48.5 | 15.6 |
| `(?i)réinitialisée`, non-ASCII line | 76.2 | 52.1 | 53.2 |

Route constraints unchanged (0.96–1.02); compiling 8–10% slower on small patterns.

The head parser scans with SSE2, then AVX2 past 32 bytes, on x86_64 and 8 bytes at a time in safe
SWAR elsewhere (ADR-225; gpu51 same-run, 2026-12-02): 0.86–0.97× of httparse's time on whole heads,
2.2× faster on heads that arrive in pieces.

### Userspace TCP/IP stack (`akio-dpdk --example stack-bench`, in-process memory wire, CPUs 2–3)

Two engines of `akio-dpdk`'s own stack joined by the in-process memory wire, no NIC and no DPDK
driver. This measures the protocol code and its I/O loop only.

| Case | akio-dpdk stack |
|---|---:|
| TCP echo, one connection, 64 KiB buffers | 1,431 MB/s each way (±10%) |
| TCP echo, one connection, 1 MiB buffers | 1,562 MB/s each way |
| sequential connections (dial, 1 request/response, close) | 63,365/s |
| median time to the first response of a new connection | 15.6 µs |
| 100 concurrent connections: all established / request-responses per second | 1.28 ms / 840 k |
| 1000 concurrent connections: all established / request-responses per second | 16.9 ms / 1,058 k |
| UDP request/response (one in flight) | 39,931/s (35,890–89,964) |

The UDP row swings by 2.5× between runs (it is one exchange at a time, so it measures the wake-up
latency of the two engine threads).

**ADR-068 (SLAAC / DAD, Accurate ECN, AF_XDP shared UMEM / multi-buffer) against its branch point**
(2026-11-21; gpu51, Linux 7.0, under `quiet.sh`, `taskset -c 2-5`; branch
`claude/dpdk-stack-30891b` against `57696b6b`, 8 alternating rounds of the full `stack-bench`;
medians, all three features off as by default):

| Case | before | after | after / before |
|---|---:|---:|---:|
| TCP echo, 64 KiB buffers | 2,657 MB/s | 2,678 MB/s | 1.01 |
| TCP echo, 1 MiB buffers | 2,074 MB/s | 2,084 MB/s | 1.00 |
| sequential connections | 78,337/s | 78,308/s | 1.00 |
| median first response | 12.31 µs | 12.29 µs | 1.00 |
| 100 concurrent: established / req-resp per second | 1.27 ms / 968 k | 1.25 ms / 956 k | 0.98 / 0.99 |
| 1000 concurrent: established / req-resp per second | 16.5 ms / 1,065 k | 16.4 ms / 1,047 k | 0.99 / 0.98 |
| UDP request/response | 274,798/s | 275,130/s | 1.00 |

The paired per-round ratios of the concurrent cases range from 0.93 to 1.05, so their 1–2% gap is
inside the run-to-run spread. The figures are higher than the table above because this host was
quiet and the run used 4 CPUs.

### eBPF acceleration (`tools/bench/ebpf.sh`)

Run on 2026-11-18 on the same host (Linux 7.0, root, under `quiet.sh`), from branch
`claude/ebpf-gaps-6b8982`. Each table is a same-run A/B: the cases alternate within each of 3
rounds of 5 s, and the figure is the median.

**Steering** (`bench-server` echo, 4 epoll I/O threads on CPUs 0–3, `AKIO_ACCEL`; `echo-bench`
with 256 connections × 64 B from 8 threads on CPUs 4–7 and 12–15). Over loopback the SYN and the
data are processed on the client's CPU, so this measures the cost of the programs and of
pinning, not the RSS locality steering is meant for (the host's NICs are down).

| `AKIO_ACCEL` | req/s | vs none |
|---|---:|---:|
| none (kernel reuseport hash) | 669,683 (±3%) | 1.00 |
| `cpu` (eBPF tier, `Steering::Cpu`) | 743,669 | 1.11 |
| `cpu-pin` (plus `pin_threads`) | 756,969 | 1.13 |
| `hash` (eBPF tier, `Steering::Hash(SrcIpPort)`) | 701,630 | 1.05 |

The programs cost nothing measurable. The gain over the kernel's hash is most likely placement
(not measured per thread): with 256 connections, the kernel's hash can leave the 4 threads unevenly loaded, while CPU steering
spreads connections by the client thread's CPU and the hash tier by Maglev slots. Pinning adds
1.8% and made the rounds steadier (±0.1%).

**SOCKS5 tunnel, userspace relay vs sockmap splice** (`ebpf-bench socks`: 2 epoll I/O threads,
8 tunnels uploading 256 KiB writes to a sink as fast as they can; CPU is the whole machine's busy
time from `/proc/stat`, per GB moved).

| Relay | Throughput | CPU-s per GB | CPUs busy |
|---|---:|---:|---:|
| userspace (`ProxyConfig::sockmap = None`) | 62.9 Gbit/s | 0.49 | 3.9 |
| sockmap (`Relay::new`) | 124.2 Gbit/s (±7%) | 0.93 | 14.5 |

Splicing doubles the tunnels' throughput (1.97×), because the relay no longer runs on the
proxy's 2 I/O threads: the kernel relays in softirq and in the psock backlog workers on every
CPU. It is not cheaper per byte here. Over loopback, the clients, the sink and the relay share
the machine's 16 CPUs, so it spends about 1.9× the CPU per GB to go twice as fast. All 8 tunnels
were spliced. The userspace relay is unchanged by the fast path's checks: in a same-run A/B
against `ab65d376` (5 alternating rounds) it ran at 1.00× on epoll (66.7 Gbit/s) and 0.99× on
io_uring (31.3 vs 31.7 Gbit/s, inside io_uring's ±7% spread).

**XDP rate limiter** (`ebpf-bench`: a UDP flood of 64-byte datagrams from 4 threads in one
network namespace over a veth pair to another; the limiter counts every packet at 1/s per
source, so nearly everything is dropped).

| Receiver | Flood sent | Handled |
|---|---:|---:|
| no XDP, a socket reading the datagrams | 1.57 Mpps | 1.42 Mpps received |
| XDP native (veth driver mode) | 2.76 Mpps | 2.15 Mpps dropped |
| XDP generic (`skb` mode) | 2.01 Mpps | 1.88 Mpps dropped |

The sender, which over veth also runs the receiver's softirq, is the limit in every row. With
the packets dropped at XDP it pushes 1.76× more in native mode and 1.28× more in generic mode
than when they go up the stack to a socket. Native XDP drops 1.52× the packets the socket path
delivers.

### eBPF acceleration tuning (M15-T19, 2026-12-19)

On `gpu51` (Ryzen 7 7800X3D, Linux 7.0.0-44-generic, root) under `quiet.sh`,
`2026-12-19 13:12:31-13:16:42 +08:00`: same-run A/B, base `dd1bf4fcf` (`main`) vs cur
`ee9035b81`, 5 alternating rounds, 2 s each (1 s warm-up for echo), 80 rows, 0 failed; details
in [report.md](../bench/results/ebpf-2026-12-19/report.md).

The steering-hash eBPF program now reads the port word directly from `sk_reuseport_md.data`
(direct packet access) and the IPv4 source with a 4-byte load; the non-shared tier reads its
251-entry slot table through a direct map-value pointer instead of `bpf_map_lookup_elem`.
`Steering::Cpu` uses an AND for power-of-two thread counts, the relay verdict drops a dead
branch and XDP cap/cost use one-instruction immediates.

`bpf_stats_enabled=1` (two alternating rounds, sum of `run_time_ns / run_cnt`):

| Program (workload) | base ns/call | cur ns/call | cur/base |
|---|---:|---:|---:|
| `akio_steer_hash` (UDP echo, every datagram) | 123.02 | **102.87** | **0.836 (−16.4%)** |
| `akio_steer_cpu` (UDP echo) | 62.20 | 62.15 | 0.999 |
| `akio_relay` (socks sockmap) | 114.33 | 112.55 | 0.984 |
| `akio_xdp_limit` (generic veth flood) | 130.04 | 130.41 | 1.003 |

End-to-end medians (5 rounds; paired cur/base in parentheses is the median of per-round ratios,
min–max): TCP echo CPU steering 731,183 → 732,481 req/s (`1.004`, `0.972–1.017`); TCP echo
hash steering 657,199 → 692,826 (`1.069`, `0.952–1.157`); UDP echo hash steering 954,928 →
886,798 (`0.941`, `0.791–0.976`); SOCKS sockmap upload 219.98 → 219.55 Gbit/s (`1.002`,
`0.983–1.003`); XDP native/generic dropped (12-thread veth flood) 1.756/3.934 → 1.759/3.915
Mpps (`0.999`/`0.996`). The hash-steering TCP/UDP rows are dominated by per-run hash placement
(new ephemeral ports per run) and cannot resolve the ~20 ns/call saving; the deterministic
CPU-steering, socks and XDP rows are neutral, and the per-call `bpf_stats` table is the
sensitive measurement.

### Connectionless UDP

**`DatagramsHandler` against per-peer UDP** (2026-11-21, ADR-065; gpu51, Ryzen 7 7800X3D, Linux
7.0, quiet host via `quiet.sh`, one alternating run: 64-byte echo, `bench-server` with 4 threads
on CPUs 0–3, `echo-bench` 64 sockets × 64 B with 8 threads on CPUs 4–11, 10-second runs, 9
rounds in rotating order; medians, server CPU per request from `/proc`):

| Server | req/s, median (range) | vs per-peer before | server CPU per request | vs before |
|---|---:|---:|---:|---:|
| per-peer `Listener::udp(..).serve`, before (`b22519ae`) | 768,144 (684,519–860,916) | 1.00 | 4,745 ns | 1.00 |
| per-peer, after | 781,173 (712,511–841,607) | 1.02 | 4,747 ns | 1.00 |
| `serve_datagrams`, epoll | 829,051 (726,597–926,309) | 1.08 | 4,407 ns | 0.93 |
| `serve_datagrams`, io_uring | 838,496 (680,238–912,182) | 1.09 | 4,364 ns | 0.92 |

The per-peer path does not regress (throughput within the run-to-run spread, CPU per request
equal). Without the peer lookup, `Conn` and per-peer cork/flush bookkeeping the connectionless
echo costs 7–8% less server CPU per request; with 64 clients on loopback the client is close to
its limit, so throughput gains less than that. Rerun with `tools/bench/udp-dgram.sh`.

### AF_XDP vs AF_PACKET under the userspace stack (`tools/bench/afxdp.sh`)

Run on 2026-11-21 on the same host (Linux 7.0, root, under `quiet.sh`), from branch
`claude/ebpf-xdp-2df444` (ADR-063). It is a same-run A/B: the two links alternate within each of 5
rounds of 5 s (the order swaps every round), and the figure is the median.

The setup: the akio-dpdk stack serves UDP and TCP echo on one end of a veth pair, in the root
namespace, with its I/O thread pinned to CPU 2. Kernel clients run in a network namespace on
the other end (4 threads on CPUs 4–7, `link-bench` example). TSO, GSO and GRO are off on both
ends, so both links move one MTU-sized frame per segment. AF_XDP ran in native XDP and copy mode
(a veth has no zero-copy AF_XDP); AF_PACKET is the existing `Device::AfPacket`.

| Case | AF_PACKET | AF_XDP | AF_XDP / AF_PACKET |
|---|---:|---:|---:|
| UDP request/response, 64 B, 4 in flight | 255,599/s (±0.3%) | 428,413/s (414–465 k) | 1.68 |
| TCP request/response, 64 B, 4 connections | 220,053/s | 348,673/s (339–379 k) | 1.58 |
| TCP connections/s (connect, 8 B echo, close) | 23,727/s | 29,492/s | 1.24 |
| TCP echo, one connection, MB/s each way | 274.6 | 814.7 | 2.97 |

AF_PACKET pays a `recvfrom` system call and an skb per received frame, plus a `write` per sent
frame. AF_XDP moves frames through shared rings: one copy into the UMEM on receive, in place on
send, and one `sendmsg` kick per batch. The difference is largest for bulk TCP, where each
direction carries full-size frames. Connection churn gains least: most of its cost is in the
kernel clients' own connect and close. This measures copy mode; zero-copy on a NIC that supports
it is not measured (the host's NICs are not used).

### HTTP and QUIC allocations, second pass (ADR-081 update, same-run A/B, 2026-11-23)

Measured on gpu51. `base` is `main` at `5cc005c0`, `new` the branch; both built in one session
and run interleaved under `quiet.sh`, 7 rounds. HTTP: `http-bench` (epoll), a fresh server per
run on CPUs 0–3 with 4 threads, `h2load` with 8 threads on CPUs 4–11, 2-second warm-up then 10
seconds, `perf stat -e cycles:u,instructions:u` on the server. HTTP/3: `quic-bench h3 10 64`,
`perf stat` on the whole process (both ends). Bulk: `quic-bench bulk 8000`, one stream. Both
QUIC cases on CPUs 2–5. Medians.

Allocator calls (bpftrace uprobes on malloc, calloc, realloc, posix_memalign and aligned_alloc):
HTTP/1.1, pipelined and h2c 1.0 → 0 per request on the server (epoll and io_uring);
`quic-bench h3` both ends 6.0 → 2.03 (left: the client's response body, which is the caller's,
and the benchmark's own request callback); QUIC bulk 482 → 21.5 per MB.

| Case | req/s base → new | × | user cycles / request | × | instructions / request | × |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1, 256 connections | 578,340 → 580,183 | 1.003 | 4,861 → 4,738 | 0.975 | 6,470 → 6,457 | 0.998 |
| HTTP/1.1 pipelined 16 × 256 | 3,800,088 → 3,798,787 | 1.000 | 2,304 → 2,314 | 1.004 | 5,435 → 5,416 | 0.997 |
| h2c 64 conns × 16 streams | 3,286,046 → 3,313,472 | 1.008 | 4,099 → 4,054 | 0.989 | 8,369 → 8,331 | 0.996 |
| HTTP/3 GET, one connection, 64 in flight (both ends) | 790,826 → 794,709 | 1.005 | 6,416 → 6,447 | 1.005 | 17,273 → 16,920 | 0.980 |
| QUIC bulk, one stream (Mbit/s) | 18,550 → 19,007 | 1.025 | | | | |

Pipelined cycles per request were 1.000–1.014× by round; bulk was faster in 7 of 7 rounds
(1.010–1.090×). A first version that took `text` bodies from akio-buf's pool measured, in the
same setup: pipelined 1.033× cycles per request (worse in 7 of 7 rounds) and 0.986× req/s;
HTTP/1.1 1.001×, h2c 0.992×. Replaced by a per-thread `Cell<Vec<u8>>` spare (the table above).

### HTTP allocations per request (ADR-081, same-run A/B, 2026-11-22)

Measured on gpu51. `base` is `main` at `7e4db2d9`, `new` the branch; `http-bench` (epoll), both
built in one session and run interleaved under `quiet.sh`, 7 rounds of 10-second `h2load` runs
with a fresh server per run (server on CPUs 0–3 with 4 threads, `h2load` with 8 threads on
CPUs 4–11; `perf stat -e cycles:u,instructions:u` on the server over the `h2load` run). HTTP/3
is `quic-bench h3 10 64` on CPUs 2–5. Medians.

Allocator calls per request (bpftrace uprobes on malloc, calloc, realloc, posix_memalign and
aligned_alloc in the server; epoll and io_uring give the same counts): HTTP/1.1 5.0 → 1.0,
pipelined 5.0 → 1.0, h2c 5.5 → 1.0, `quic-bench h3` both ends 9.0 → 6.0. The one left on the
server is the handler's body (`ctx.text(200, "Hello, World!")` makes a `String`).

| Case | req/s base → new | × | server user cycles / request | × | instructions / request | × |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1, 256 connections | 580,082 → 579,612 | 0.999 | 4,948 → 4,883 | 0.987 | 6,904 → 6,471 | 0.937 |
| HTTP/1.1 pipelined 16 × 256 | 3,700,614 → 3,815,779 | 1.031 | 2,484 → 2,329 | 0.938 | 6,055 → 5,436 | 0.898 |
| h2c 64 conns × 16 streams | 3,152,801 → 3,285,438 | 1.042 | 4,355 → 4,092 | 0.940 | 9,013 → 8,376 | 0.929 |
| HTTP/3 GET, one connection, 64 in flight | 870,751 → 884,259 | 1.016 | | | | |

Plain HTTP/1.1 is held by the client and the kernel, so its req/s does not move; its cycles per
request ranged 0.96–1.01× by round. HTTP/3 was faster in 6 of 7 rounds.

### WebSocket over HTTP/2 (ADR-060, h2c A/B)

Measured 2026-11-21 on gpu51. Question: does accepting extended CONNECT change the h2c request
path? The changes there are a `:protocol` check in the header decoder, a `tunnel` flag on the
stream, and the parked context as a two-case enum. `base` is `main` at `b22519ae`, `new` the
branch (`http-bench`, epoll); both built in one session and run interleaved under `quiet.sh`,
7 rounds (5 s runs, a fresh server per run; server on CPUs 0–3 with 4 threads, `h2load` with
8 threads on CPUs 4–7 and 12–15). `±` is half the min–max spread of the rounds.

| Load | base median | new median | new / base (medians) | per-round ratio median |
|---|---:|---:|---:|---:|
| h2c 64 conns × 16 streams | 3,607,629 (±22%) | 3,801,917 (±36%) | 1.054 | 0.991 |
| h2c 16 conns × 128 streams | 5,373,158 (±10%) | 5,022,618 (±11%) | 0.935 | 1.004 |

**Answer: no measurable change.** h2c rounds on this host spread far wider than the difference: both directions appear in each row (h2c 64 × 16
per-round ratios 0.54–1.26, 16 × 128 0.82–1.14), and the per-round ratio medians are within 1%.

### WebRTC endpoints (ADR-086, same-run A/B)

Measured 2026-11-22 on gpu51. Question: do ADR-086's changes slow the default send and receive
paths? With the default configuration (no ECN, no latching), what is left on those paths is:

- an extra codepoint branch where ICE datagrams are polled;
- a check of the configured marking per received STUN datagram;
- a keepalive timer check, which is off here.

`base` is `main` at `da0637aa` (mDNS changes only since the branch's base), `new` the branch.
The workload, builds and runs are as in the ADR-082 section below: `webrtc-bench`, separate
target directories, `quiet.sh` on CPUs 2–9, 7 interleaved rounds of 5 s each, base first in
each pair.

| Mode | base median (MB/s) | new median (MB/s) | new / base (medians) | per-round ratio median |
|---|---:|---:|---:|---:|
| media | 178.0 (±0.1%) | 177.9 (±0.8%) | 0.999 | 0.998 |
| dc | 156.2 (±0.1%) | 155.7 (±0.8%) | 0.997 | 0.997 |

**Answer: no measurable change.** The ranges overlap in both modes (per-round ratios: media
0.986–1.002, dc 0.992–1.010), as in ADR-082's run.

### WebRTC endpoints (ADR-082, same-run A/B)

Measured 2026-11-22 on gpu51. Question: do ADR-082's changes slow the default send and receive
paths? With the default configuration (no ECN, no latching, no estimator), what is left on those
paths is:

- a flag check per received RTP packet (RFC 6679 counting);
- one more guard per received DTLS record (handshake latching);
- a third argument on relayed sends;
- a smoothness flag in the pacer, which is off here.

`base` is `main` at `7e4db2d9`, `new` the branch. The workload is `webrtc-bench`, two loopback
`Endpoint`s: one-way VP8 RTP in `media`, one data channel with 64 kB messages in `dc`. Both were
built in one session into separate target directories and run interleaved under `quiet.sh` on
CPUs 2–9, 7 rounds of 5 s each, base first in each pair. `±` is half the min–max spread of the
rounds.

| Mode | base median (MB/s) | new median (MB/s) | new / base (medians) | per-round ratio median |
|---|---:|---:|---:|---:|
| media | 177.8 (±0.5%) | 177.6 (±0.4%) | 0.999 | 0.998 |
| dc | 155.6 (±0.9%) | 155.2 (±0.5%) | 0.997 | 0.997 |

**Answer: no measurable change.** The ranges overlap in both modes (dc per-round ratios
0.987–1.003). ADR-077 measured data channels at 0.990 / 0.993 against its own base.

### TURN relay (ADR-083, same-run A/B)

Measured 2026-11-22 on gpu51. Question: do dual allocations and ECN copying slow the UDP relay?
Per relayed datagram the server now:

- reads `Conn::rx_ecn()`;
- finds the relayed address of the peer's family (a list of one or two) instead of a field;
- tests the codepoint before the old send call.

A marked datagram goes out through the ECN send path instead (a copy toward the client, an
`IP_TOS` control message).

`main` is `b789624f`, `branch` the branch. The workload is `turn-relay-bench 8 6 4`: 8
client/peer pairs, 100-byte datagrams both ways for 6 s, 4 listener threads. Both binaries were
built into separate target directories and run alternately under `quiet.sh`, the order swapped
every round. `b-ecn` is the branch with every datagram marked ECT(0) (`TURN_BENCH_ECN=2`), so
the relay copies the codepoint.

| Run | Variant | Rounds | Mean (datagrams/s) | Median | Min–max |
|---|---|---:|---:|---:|---:|
| 1 | main | 6 | 306.9k | 297.3k | 276k–379k |
| 1 | branch | 6 | 293.5k | 297.5k | 228k–345k |
| 1 | b-ecn | 6 | 276.0k | 278.4k | 229k–311k |
| 2 | main | 10 | 304.6k | 298.9k | 251k–388k |
| 2 | branch | 10 | 305.7k | 302.3k | 245k–375k |

- Run 1: branch / main per round 0.83–1.15, median 0.953.
- Run 2 was added to settle that: per-round ratios 0.81–1.31, median 0.969, mean 1.013.

**Answer: no measurable change.** The medians and the second run's means are equal within 1 %,
and rounds vary by about ±20 %, as in ADR-076's run of the same bench. Marking every datagram
costs about 6 % (b-ecn / branch per-round median 0.941, range 0.84–1.16), within the same
spread. Unmarked traffic, the common case, takes the old path.
### TURN relay (ADR-091, same-run A/B)

Measured 2026-11-23 on gpu51. Question: do DSCP copying and ICMP relaying slow the UDP relay?
Per relayed datagram the server now reads `Conn::rx_tos()` instead of `rx_ecn()` and tests the
whole byte instead of its two ECN bits; its relay sockets have `IP_RECVERR` (no cost while no
ICMP error arrives). A datagram with DSCP goes out with an `IP_TOS` / `IPV6_TCLASS` control
message, as an ECN-marked one did.

`main` is `5cc005c0`, `branch` the branch. The workload is `turn-relay-bench 8 6 4`, as for
ADR-083. Both binaries were built into separate target directories and run alternately under
`quiet.sh`, the order reversed every round. `b-ecn` marks every datagram ECT(0)
(`TURN_BENCH_ECN=2`), `b-tos` DSCP EF + ECT(0) (`TURN_BENCH_TOS=186`): the relay copies the byte.

| Variant | Rounds | Mean (datagrams/s) | Median | Min–max |
|---|---:|---:|---:|---:|
| main | 8 | 290.7k | 285.8k | 248k–333k |
| branch | 8 | 307.9k | 321.9k | 240k–346k |
| b-ecn | 8 | 268.7k | 268.7k | 207k–310k |
| b-tos | 8 | 271.9k | 282.7k | 213k–310k |

- branch / main per round: 0.88–1.36, median 1.061, mean 1.064.
- b-tos / b-ecn per round: 0.88–1.35, median 0.973, mean 1.022.
- Marked / unmarked (branch): b-ecn median 0.899, b-tos median 0.881, ranges 0.63–1.12 and
  0.72–1.12.

**Answer: no measurable change.** Unmarked traffic is as fast as on main (rounds vary by about
±20 %, as in ADR-076's and ADR-083's runs). A datagram carrying DSCP costs what an ECN-marked one
did: the same control message, one byte wider in meaning. Marking every datagram costs about
10 % here (about 6 % in ADR-083's run), within the spread.

### TURN relay, TTL copied (ADR-091 update, same-run A/B)

Measured 2026-11-23 on gpu51. Question: does copying the TTL slow the UDP relay? With
`copy_ttl` on (the default) the server's listener and relay sockets report every datagram's TTL
(`IP_RECVTTL`: one more control message per received datagram, read in the same walk as the
traffic class), and every relayed datagram goes out with an `IP_TTL` control message (the
bench's senders use the default 64, so every relayed datagram carries 63): what was the
unmarked fast path now always carries a control message.

`main` is `631d7e27`, `branch` the branch, `b-nottl` the branch with `TURN_BENCH_COPY_TTL=0`
(no TTL asked for or sent: the old path). The workload is `turn-relay-bench 8 6 4`, as for
ADR-083 and ADR-091. Both binaries were built into separate target directories and run
alternately under `quiet.sh`, the order rotated every round.

| Variant | Rounds | Mean (datagrams/s) | Median | Min–max |
|---|---:|---:|---:|---:|
| main | 8 | 268.8k | 276.3k | 221k–306k |
| branch | 8 | 275.1k | 273.3k | 243k–301k |
| b-nottl | 8 | 293.5k | 288.7k | 249k–354k |

- branch / main per round: 0.80–1.32, median 1.022, mean 1.039.
- b-nottl / main per round: 0.84–1.49, median 1.039, mean 1.111.
- branch / b-nottl per round: 0.78–1.14, median 0.943, mean 0.950.

**Answer: no measurable change against main.** Copying the TTL costs about 5 % against the same
binary not copying it, as marking every datagram with ECN did (ADR-083: about 6 %), well inside
the rounds' ±20 % spread.

### Bound UDP socket receive, arrival interface (ADR-093, same-run A/B)

Measured 2026-11-23 on gpu51 (Ryzen 7 7800X3D, Linux 7.0, `quiet.sh`). Question: does reporting
the arrival interface slow the receive path of sockets that do not ask for it, and what does it
cost a socket that does? The receive slots' control buffers grew from 96 to 128 bytes and the
control-message walk now also matches `IP_PKTINFO` / `IPV6_PKTINFO`, on every UDP socket of the
engine; a socket with `set_recv_interface(true)` gets one more control message (an
`in_pktinfo`, 28 bytes with its header) per datagram and the loop stores its index.

`udp-recv-bench` (`crates/akio/examples/udp-recv-bench.rs`): one `bind_udp` socket on
`127.0.0.1`, 4 sender threads flooding it with 64-byte datagrams from 16 sockets each (open
loop: the engine's one UDP I/O thread is saturated), 5 s per run, the whole process on CPUs
2–7. `main` is `50a82315` (the same example without the opt-in), `off` the branch without it,
`on` the branch with it. 10 rounds, the order rotated every round.

| Variant | Rounds | Mean (datagrams/s) | Median | Min–max | I/O thread CPU per datagram (median) |
|---|---:|---:|---:|---:|---:|
| main | 10 | 1,445,308 | 1,446,612 | 1,437,756–1,448,373 | 691 ns |
| off | 10 | 1,443,672 | 1,444,771 | 1,438,659–1,447,001 | 692 ns |
| on | 10 | 1,434,652 | 1,434,630 | 1,430,074–1,437,895 | 697 ns |

- off / main per round: 0.993–1.006, median 0.999, mean 0.999.
- on / off per round: 0.991–0.998, median 0.994, mean 0.994.
- on: every datagram had its interface (`rx_interface` non-zero for all of them).

**Answer: no measurable change for sockets that do not opt in** (0.1 %, inside the ±0.5 %
spread of the rounds). Opting in costs about 0.6 % on a saturated receiver, about 5 ns per
datagram: the extra control message the kernel copies out and its parse. Rerun:
`taskset -c 2-7 target/release/examples/udp-recv-bench off|on 5 4 16 64`.

### NUMA placement (ADR-088, same-run A/B)

Measured 2026-11-23 on gpu51 (`tools/bench/numa.sh`, `quiet.sh`, 5 interleaved rounds, 5 s each):
`http-bench` / `bench-server` on CPUs 0-3 with 4 epoll threads, the load generators on 4-11.
gpu51 has one NUMA node, so this shows what placement costs, not what it gains across nodes.
Medians, ratio to placement off:

| Case | off | `spread` | `spread+cpu` | `spread+cpu+incoming` |
|---|---:|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns (req/s) | 582,693 | 1.000x | 0.996x | 1.001x |
| HTTP/1.1 pipelined 16 x 256 | 3,821,952 | 0.998x | 0.997x | 0.997x |
| h2c 64 x 16 | 3,313,033 | 0.995x | 1.000x | 1.005x |
| TCP echo 64 B x 256 | 647,922 | 1.026x | 1.006x | 0.982x |

Spread between rounds is 0.1–0.8 % for the HTTP cases and 2–8 % for TCP echo. `spread` on one node
gives each thread the same CPUs `taskset` already did; `+cpu` pins one CPU per thread;
`+incoming` cannot match on loopback (the client's CPUs process the packets).

#### io_uring rings on the loop's node (ADR-088 update, same-run A/B against main)

Measured 2026-11-23 on gpu51, same setup with `KIND=akio-uring` (4 io_uring threads), modes off
and `spread+cpu`: the branch (`akio-uring`) against `main` at `5cc005c0` (`base-uring`,
`BASE_DIR`), 5 rounds, the two builds' order alternating per round. Medians, branch / main:

| Case | off: branch | off: ratio | `spread+cpu`: branch | `spread+cpu`: ratio |
|---|---:|---:|---:|---:|
| HTTP/1.1 plaintext, 256 conns (req/s) | 587,239 | 0.999x | 587,112 | 1.000x |
| HTTP/1.1 pipelined 16 x 256 | 3,877,056 | 0.997x | 3,885,321 | 0.997x |
| h2c 64 x 16 | 3,216,761 | 0.992x | 3,234,563 | 0.994x |
| TCP echo 64 B x 256 | 677,393 | 1.035x | 660,826 | 0.966x |

With placement off the two builds create rings the same way and run the same I/O path, so the
off column is the noise floor (h2c rounds spread 1.5 %, TCP echo up to 20 % in both builds);
`spread+cpu` is within it. On one node the ring's memory is on the same node either way: this
shows the change costs nothing, not what it gains. SQPOLL is not covered (the bench servers have
no switch for it).

### Audio jitter buffer (ADR-087, same-run A/B)

Measured 2026-11-22 on gpu51. The questions:

1. Does ADR-087 slow the receive path with the jitter buffer off (the default)?
2. What does the buffer cost when it is on?

With the buffer off, the receive path gains:

- a flag check per media packet;
- for audio, a length check and two counter adds (the bitrate the E-model uses);
- an `Option` check per received stream when the next timeout is computed.

`base` is `main` at `b789624f` with the branch's `webrtc-bench` example copied in; `new` is the
branch.

- Two loopback `Endpoint`s carry one-way RTP: VP8 in `media`, Opus in `audio`.
- In `audio` the frames are 160 bytes and their timestamps follow the wall clock (at most one
  frame per 48 kHz tick, so a jitter buffer plays them in real time).
- `audio-jb` is `audio` into the receiver's buffer (`PlayoutDelay::default()`), on the new build
  only.
- The `audio` rate is paced by the sender, so the column that answers the questions is CPU per
  frame: the CPU time of all the process's threads (`/proc/self/task/*/schedstat`) per frame
  received, both peers included.

Both builds were made in one session into separate target directories, and run interleaved under
`quiet.sh` on CPUs 2–9, 5 s per run, base first in each pair: 7 rounds of `media`, 11 of `audio`.
`±` is half the min–max spread of the rounds.

| Mode | base median | new median | new / base (medians) | per-round ratio median |
|---|---:|---:|---:|---:|
| media (MB/s) | 178.1 (±0.6%) | 177.9 (±1.5%) | 0.999 | 0.998 |
| audio (k frames/s) | 44.5 (±0.9%) | 44.3 (±0.5%) | 0.996 | 0.998 |
| audio, CPU per frame (µs) | 8.48 (±1.9%) | 8.47 (±0.8%) | 0.999 | 0.994 |
| audio-jb, CPU per frame (µs) | | 9.80 (±0.7%) | 1.157 against new `audio` | |

`akio-rtp --example jitter-bench` (CPU 2) times the buffer alone: push and pop of 20 ms frames
under 0..60 ms of jitter with 2 % loss. It takes 46.7 ns per frame (best of 5, three runs
46.6–46.8).

**Answer:**

1. Off: no measurable change. Every range overlaps, and the CPU per frame is 8.47 against 8.48
   µs (per-round ratios 0.968–1.008).
2. On: 1.3 µs more CPU per frame (+16 %) at 44k frames per second. That is about 30 times the
   buffer's own 47 ns: most of it is the timer wake-up and the peer's drive / dispatch, once
   for each frame handed out at its playout instant rather than with the packet that brought
   it. At 50 frames per second, one Opus call, that is 65 µs of CPU per second.

### Video playout buffer (ADR-092, same-run A/B)

Measured 2026-11-23 on gpu51. The questions:

1. Does ADR-092 slow the receive path with the video buffer off (the default)?
2. What does the buffer cost when it is on?
3. Did moving the audio jitter buffer's statistics into a shared estimator change it?

With the buffer off, the receive path gains:

- a flag check per assembled-frame batch;
- for audio, a packet-length update per packet (two compares and a store);
- an `Option` check per received stream when the next timeout is computed.

`base` is `main` at `5cc005c0` with the branch's `webrtc-bench` example copied in, its
`set_video_playout_buffer` call removed. `new` is the branch.

- Modes:
  - `media` (VP8), `audio` and `audio-jb` (Opus) are as in the ADR-087 section.
  - `video` is VP8 of 1000-byte single-packet frames, with timestamps following the wall clock
    (at most one frame per 90 kHz tick), so a playout buffer plays them in real time.
  - `video-jb` is `video` into the receiver's playout buffer (`PlayoutDelay::default()`), on the
    new build only.
- CPU per frame is the CPU time of all the process's threads per frame received, both peers
  included.
- Both builds were made in one session into separate target directories. They ran interleaved
  under `quiet.sh` on CPUs 2–9, 5 s per run, base first in each pair: 7 rounds of `media`,
  `audio`, `audio-jb`; 11 of `video` / `video-jb`.
- `±` is half the min–max spread of the rounds.

| Mode | base median | new median | new / base (medians) | per-round ratio median (range) |
|---|---:|---:|---:|---:|
| media (MB/s) | 177.8 (±0.5%) | 177.8 (±0.3%) | 1.000 | 1.002 (0.996–1.005) |
| audio, CPU per frame (µs) | 8.49 (±0.7%) | 8.50 (±0.3%) | 1.001 | 1.002 (0.993–1.006) |
| audio-jb, CPU per frame (µs) | 9.75 (±0.4%) | 9.75 (±0.6%) | 1.000 | 0.998 (0.993–1.005) |
| video (k frames/s) | 49.1 (±0.5%) | 49.0 (±0.3%) | 0.998 | 1.000 (0.996–1.006) |
| video, CPU per frame (µs) | 8.92 (±2.1%) | 8.94 (±1.2%) | 1.002 | 1.002 (0.972–1.021) |
| video-jb, CPU per frame (µs) | | 10.08 (±1.6%) | 1.128 against new `video` | |

`akio-rtp --example jitter-bench` (CPU 2, best of 5 runs, three runs each):

- `video` mode, the playout buffer alone: 30 frames/s completed under 0..40 ms of jitter, a
  keyframe every 60, 2 % flagged repaired. 44.1 ns per frame (44.1–44.2).
- The audio buffer alone: 48.5 ns per frame (48.0–48.5) against base 47.0 (46.7–47.1).

**Answer:**

1. Off: no measurable change. The CPU per frame is 8.94 against 8.92 µs for video and 8.50
   against 8.49 µs for audio, and every per-round range spans 1.
2. On: 1.14 µs more CPU per frame (+13 %) at 49k frames per second. As for audio, most of it is
   the timer wake-up and dispatch for each frame handed out at its playout instant; the buffer
   itself takes 44 ns. One 30 frames/s stream costs about 34 µs of CPU per second.
3. The shared estimator costs the audio buffer 1.5 ns per frame in isolation (+3 %). End to end
   (`audio-jb`) it does not show: 9.75 against 9.75 µs.

### Video playout buffer, second pass (ADR-092 update, same-run A/B)

Measured 2026-11-23 on gpu51. The question: do the hole deadlines, the frame-size estimator,
the Opus band and the late-arrival bookkeeping slow the receive path, with the buffers off and
on? Without loss the new per-batch work is one `blocked()` check (two map lookups) and, per
frame into the buffer, one Kalman update.

`base` is `main` at `631d7e27`; `new` is the branch. Both were built in one session into
separate target directories and ran interleaved under `quiet.sh` on CPUs 2–9, 5 s per run,
base first in each pair: 7 rounds of `media`, `audio`, `audio-jb`; 11 of `video` / `video-jb`
(the modes as in the section above, `video-jb` on both builds now). `±` is half the min–max
spread of the rounds.

| Mode | base median | new median | new / base (medians) | per-round ratio median (range) |
|---|---:|---:|---:|---:|
| media (MB/s) | 177.8 (±1.5%) | 177.6 (±0.3%) | 0.999 | 0.998 (0.976–1.002) |
| audio, CPU per frame (µs) | 8.44 (±0.4%) | 8.41 (±0.7%) | 0.996 | 0.994 (0.989–1.005) |
| audio-jb, CPU per frame (µs) | 9.76 (±0.7%) | 9.74 (±1.8%) | 0.998 | 0.998 (0.993–1.035) |
| video (k frames/s) | 49.1 (±0.2%) | 49.1 (±0.6%) | 1.000 | 1.000 (0.990–1.004) |
| video, CPU per frame (µs) | 8.87 (±0.7%) | 8.87 (±1.8%) | 1.000 | 1.001 (0.989–1.032) |
| video-jb (k frames/s) | 49.0 (±0.2%) | 49.1 (±0.4%) | 1.002 | 1.000 (0.992–1.002) |
| video-jb, CPU per frame (µs) | 10.03 (±0.7%) | 10.01 (±2.0%) | 0.998 | 0.999 (0.993–1.040) |

`akio-rtp --example jitter-bench` (CPU 2, best of 5 runs, three runs each):

- `video`, the playout buffer alone: 60.3 ns per frame (60.3–60.4) against base 43.9
  (43.5–44.2).
- The audio buffer alone: 47.9 ns (47.8–48.2) against 48.2 (47.8–48.2): unchanged.

**Answer:** no measurable change end to end, off or on; every per-round range spans 1. The
playout buffer alone costs 16 ns more per frame (+37 %): the Kalman update (a square root and an
exponential per frame). For a 30 frames/s stream that is half a microsecond of CPU a second,
under 0.2 % of the 10 µs per frame the whole receive path takes. The hole deadlines cost
nothing measurable without loss; with loss, what they change is shown by the tests (ADR-092
update), not by CPU.

### Keyframe request on a given-up packet (ADR-092 update, same-run A/B)

Measured 2026-11-23 on gpu51. The question: does the per-frame keyframe bookkeeping slow the
video receive path, with the playout buffer off and on? Without loss it is one branch per frame
out of the assembler and an RTT lookup per batch; no request goes out.

`base` is `main` at `50a82315`; `new` is the branch. Both were built in one session into
separate target directories and ran interleaved under `quiet.sh` on CPUs 2–9, 5 s per run,
base first in each pair: 7 rounds of `media`, 11 of `video` / `video-jb` (the modes as in the
sections above). `±` is half the min–max spread of the rounds.

| Mode | base median | new median | new / base (medians) | per-round ratio median (range) |
|---|---:|---:|---:|---:|
| media (MB/s) | 177.4 (±0.3%) | 177.8 (±0.3%) | 1.002 | 1.002 (0.998–1.003) |
| video (k frames/s) | 49.0 (±0.5%) | 49.0 (±0.3%) | 1.000 | 1.000 (0.994–1.004) |
| video, CPU per frame (µs) | 8.96 (±1.7%) | 8.93 (±1.3%) | 0.997 | 0.996 (0.986–1.023) |
| video-jb (k frames/s) | 49.0 (±0.5%) | 49.0 (±0.2%) | 1.000 | 1.000 (0.998–1.008) |
| video-jb, CPU per frame (µs) | 10.04 (±2.3%) | 10.04 (±0.8%) | 1.000 | 1.000 (0.964–1.006) |

**Answer:** no measurable change; every per-round range spans 1. What the requests do under loss
is shown by the tests and the pion `client-loss` interop (ADR-092 update), not by CPU.

### TURN relay and WebRTC data channel (ADR-091 update 2, same-run A/B)

Measured 2026-11-23 on gpu51. The question: do ICMP on the endpoint's host sockets
(`bind_udp_icmp`), the `EMSGSIZE` check after each send to a peer and the TTL 1 report slow the
relay or the data channel? Without errors the new work per datagram is one branch on the send's
result; the TTL check already existed.

`main` is `50a82315`; `branch` is `claude/icmp-ice-ptb-ac981a`. Both were built in one session into
separate target directories and ran alternately (main first in odd rounds) under `quiet.sh` on
CPUs 2–9: 8 rounds of `turn-relay-bench 8 6 4` and `webrtc-bench dc 5`. `±` is half the min–max
spread of the rounds.

| Metric | main median | branch median | branch / main (medians) | per-round ratio median (range) |
|---|---:|---:|---:|---:|
| relay to peer (datagrams/s) | 98.0k (±36%) | 79.3k (±29%) | 0.809 | 0.829 (0.560–2.666) |
| relay to client (datagrams/s) | 179.6k (±27%) | 187.8k (±14%) | 1.046 | 1.028 (0.812–1.444) |
| relay total (datagrams/s) | 273.6k (±24%) | 267.6k (±9%) | 0.978 | 0.967 (0.825–1.652) |
| data channel (MB/s) | 156.2 (±0.5%) | 156.4 (±1.0%) | 1.001 | 1.001 (0.987–1.008) |

The to-peer direction swings from 38k to 110k datagrams/s between rounds of one build, so its
lower branch median in that run called for a rerun: 12 more rounds of `turn-relay-bench 8 6 4`
alone, same binaries, same alternation, once the host was free.

| Metric (12-round rerun) | main median | branch median | branch / main (medians) | per-round ratio median (range) |
|---|---:|---:|---:|---:|
| relay to peer (datagrams/s) | 85.6k (±27%) | 101.1k (±37%) | 1.181 | 1.128 (0.384–1.711) |
| relay to client (datagrams/s) | 176.9k (±21%) | 181.9k (±21%) | 1.029 | 1.039 (0.715–1.288) |
| relay total (datagrams/s) | 272.4k (±14%) | 282.0k (±16%) | 1.035 | 1.048 (0.833–1.262) |

**Answer:** no measurable change. The data channel is unchanged (1.001). The relay's to-peer
median moved the other way in the rerun (0.829, then 1.128), and the total's per-round
ratio medians, 0.967 and 1.048, both sit inside ranges spanning 1: the difference is the
benchmark's round-to-round noise. The code on that path adds only a branch on `Err`.
### WebSocket echo hot path (ADR-114, same-run A/B, 2026-11-23)

Measured on gpu51 with HttpArena (`lbench.sh`, gcannon `--ws`, 3 rounds rotated through the
frameworks under `quiet.sh`; each cell is the median of the rounds' best runs, messages/s).
`base` is `main` at `50a82315`, `new` the branch at `26b811df` (epoll), `new uring` the same
image with `AKIO_BACKEND=uring`. Proa (hyper/tokio) and aegon (C++, io_uring) are the
references.

| Profile, connections | base | new | new uring | Proa | aegon |
|---|---:|---:|---:|---:|---:|
| echo-ws 512 | 1,238,935 | 1,246,570 | 1,320,428 | 1,326,022 | 1,504,108 |
| echo-ws 4096 | 1,219,923 | 1,226,534 | 1,290,178 | 1,295,152 | 1,462,389 |
| echo-ws 16384 | 1,001,201 | 1,011,967 | 1,033,495 | 1,063,916 | 1,107,695 |
| echo-ws-pipeline 512 | 15,706,281 | 17,818,291 | 18,783,212 | 20,411,337 | 21,666,665 |
| echo-ws-pipeline 4096 | 15,327,769 | 17,276,070 | 18,174,716 | 19,575,849 | 20,578,489 |
| echo-ws-pipeline 16384 | 12,881,923 | 14,406,467 | 14,870,788 | 16,009,088 | 15,954,646 |
| echo-ws-limited 512 | 846,459 | 849,097 | 851,829 | 854,518 | 856,826 |
| echo-ws-limited 4096 | 834,096 | 834,244 | 829,513 | 835,891 | 827,741 |

echo-ws-pipeline (16 messages per read) gains 12–13%; echo-ws (one message per read) is held
by the system calls, 1%; echo-ws-limited is unchanged. The same HTTP/1 and HTTP/2 profiles,
2 rounds (base → new): baseline 4096c 1,086,896 → 1,088,748, pipelined 7,246,521 →
7,166,166, baseline-h2 256c 6,700,900 → 6,740,683, 1024c 6,445,597 → 6,461,342 (the HTTP path
did not change; the pipelined rounds overlap).

`perf` during echo-ws-pipeline 4096c: both akio and Proa make one `recv` and one `writev` /
`sendto` per read. Before the change akio spent 30.6 k instructions per read to Proa's 22.8 k;
after it, user space is 13% of akio's cycles (`on_data`, `send_data`, UTF-8 checking and
unmasking lead) against Proa's 6% (Proa does not check UTF-8). aegon does as much per message
as akio (it checks UTF-8) and makes no send or receive system calls: io_uring with multishot
receive and its sends submitted through the ring. akio's io_uring backend receives through the
ring but still writes with `writev`, so `new uring` gets 5–6% over epoll and stays behind
aegon, most on echo-ws.

### Request checks and client timer cancel (akit A169, A171, same-run A/B, 2026-11-26)

Measured on gpu51 after the merge (rule 16 asks for it before). A169 refuses malformed requests:
HTTP/1 counts `Host` fields, and HTTP/2 and HTTP/3 check every field name and value byte
(`h2::valid_field` / `invalid_value`, akio-h3's `header_list`). A171 cancels a client request's
timer job when the request ends: one more message to akio-http's timer thread per request with a
timeout. `A` is `main` at `111004f8` (before the merge), `B` is `0fc8f3a7`. Both were built in one
session, each with its own target directory, and run interleaved under `quiet.sh`; the order
within a round was reversed every other round. Server: `tools/bench/http.sh` with `BASE_DIR`
(server on CPUs 0–3 with 4 threads, `h2load` with 8 threads on CPUs 4–7 and 12–15, 5 s runs, a
fresh server per run). Client: `client-bench 5 64 2 <backend> <h1|h2> 10000` on CPUs 2–9: 64
request loops, 2 client and 2 server threads in one process, a 10 s timeout on every request,
through `Client` (`h1`) or one `H2Client` connection per client thread (`h2`); `uring` runs the
server and the client connections on io_uring. Medians; `per round` is the median of the
per-round B/A ratios, with their range; `±` is half the min–max spread where it is over 3%.

| Load | backend | rounds | A | B / A | per round |
|---|---|---:|---:|---:|---|
| HTTP/1.1 plaintext, 256 conns | epoll | 11 | 734,297 | 1.001 | 1.001 (0.755–1.010) |
| HTTP/1.1 plaintext, 256 conns | io_uring | 11 | 871,090 (±7%) | 0.983 | 0.999 (0.764–1.123) |
| HTTP/1.1 pipelined ×16, 256 conns | epoll | 11 | 4,491,286 | 1.004 | 1.003 (0.998–1.025) |
| HTTP/1.1 pipelined ×16, 256 conns | io_uring | 11 | 4,932,585 | 1.022 | 1.025 (1.013–1.027) |
| h2c 64 conns × 16 streams | epoll | 11 | 485,806 | 0.996 | 0.996 (0.978–1.000) |
| h2c 64 conns × 16 streams | io_uring | 11 | 497,450 | 0.996 | 0.997 (0.987–1.006) |
| h2c 16 conns × 128 streams | epoll | 11 | 468,498 | 0.995 | 0.996 (0.979–1.002) |
| h2c 16 conns × 128 streams | io_uring | 11 | 529,664 | 0.999 | 1.000 (0.993–1.017) |
| h2c 64 × 16, handlers inline ¹ | epoll | 9 | 4,393,379 (±13%) | **0.929** | 0.933 (0.908–1.242) |
| h2c 64 × 16, handlers inline ¹ | io_uring | 9 | 4,578,646 (±13%) | **0.934** | 0.941 (0.815–1.053) |
| h2c 16 × 128, handlers inline ¹ | epoll | 9 | 6,131,699 | **0.907** | 0.905 (0.869–0.948) |
| h2c 16 × 128, handlers inline ¹ | io_uring | 9 | 5,952,345 | **0.917** | 0.918 (0.882–0.961) |
| HTTP/3 GET, `quic-bench h3 10 64` (CPUs 2–5) | – | 11 | 726,321 | 0.990 | 0.989 (0.968–1.018) |
| client HTTP/1.1, 10 s timeout | epoll | 11 | 252,953 (±4%) | 1.008 | 1.008 (0.930–1.039) |
| client HTTP/1.1, 10 s timeout | io_uring | 11 | 307,139 (±4%) | **0.938** | 0.931 (0.900–1.006) |
| client h2, 10 s timeout | epoll | 11 | 281,072 | 1.040 | 1.032 (1.014–1.054) |
| client h2, 10 s timeout | io_uring | 11 | 554,447 (±4%) | 1.070 | 1.030 (0.944–1.110) |
| client HTTP/1.1, 10 s timeout (control run) | io_uring | 9 | 305,889 | **0.944** | 0.942 (0.933–0.956) |
| client HTTP/1.1, no timeout (control run) | io_uring | 9 | 328,058 (±4%) | 0.992 | 0.992 (0.944–1.070) |
| client HTTP/1.1, 10 s timeout (control run) | epoll | 9 | 254,381 | 1.003 | 1.006 (0.980–1.040) |
| client HTTP/1.1, no timeout (control run) | epoll | 9 | 302,496 | 1.006 | 1.008 (0.994–1.017) |

¹ `AKIO_H2_RUN_ON_POOL=0`: `http-bench` with `H2Config::run_on_pool` off. Both were renamed the same day:
the switch is `H2Config::handlers_on_logical_pool`, and `http-bench` serves HTTP/2 on the pool with
`AKIO_BENCH_H2_POOL=1` (ADR-094's update of 2026-11-26).

**A169: no measurable cost on HTTP/1.1, 7–9% on h2c with inline handlers.** HTTP/1.1 is
unchanged. The io_uring plaintext 0.983 comes from single runs that fell to 0.75–0.87 of the
usual rate, on both builds (B three times, A once, and one epoll B run); its per-round median is 0.999. Pipelined
io_uring +2.5% in every round is layout, since HTTP/1 only gained a `Host` counter. With h2c on
the pool (the default) the pool is the limit and the change shows only as −0.4%. With the
handlers inline, B is slower in 33 of 36 runs. `perf` on the inline 64 × 16 server (epoll,
twice each) puts `h2::Core::headers_complete`, where the checks are inlined, at 6.7–6.8% of the
server's samples on A and 10.1–10.2% on B (`h2load` 4.27 → 4.06 M req/s in those runs). The
per-byte `matches!` loops over every name (`valid_field`) and every value, pseudo-headers too
(`invalid_value`), each a separate pass beside the UTF-8 check, cost about 3.5% of the CPU at
4–6 M requests/s. A lookup table, or folding the checks into the UTF-8 pass or the HPACK
decoder, would be the place to win it back. HTTP/3 −1% (B slower in 9 of 11 rounds) is at the
edge of the noise: the same checks behind a whole QUIC stack.

**A171: a cost of about 6% on the HTTP/1.1 client over io_uring with a timeout; none
elsewhere.** The control run shows that it comes with the timeout: without one the same case is
0.992, with one 0.944 (B slower in 9 of 9 rounds). On epoll the HTTP/1.1 client is unchanged,
and the h2 client is 3–7% faster with B: before A171 the timer thread kept every request of the
last 10 s (3–5 million jobs at these rates), and each h2 job held the request's callback and
stream state. The likely cause on HTTP/1.1: `Exchange::drop` (`client.rs`) now calls
`timer::cancel`, a second `mpsc` send per request from the client's I/O thread that wakes the
parked timer thread (`timer::run` waits in `recv_timeout`) a second time, and `timer::after`
takes its key from one process-wide `AtomicU64` (`NEXT.fetch_add`). On epoll the I/O thread
already makes a `read` and a `write` per request; on io_uring it makes almost no system call of
its own, so the extra wake-up weighs more. The timeout costs 16% on the epoll client and 7% on
io_uring on `A` already (one send and one wake per request), so a timer kept on the client's
own loop (akio-timer) rather than a thread fed through a channel would remove both costs.

**The h2c drop since `d33d4dd3`.** The h2c rows on the pool are 9–13× below the inline ones
and the campaign's h2c figures (4.1–5.4 M req/s): since `d33d4dd3` (2026-11-25, ADR-094 update)
`H2Config::run_on_pool` is on by default, so every h2c request of `http-bench` goes through the
logical pool. Same host, same binaries: 0.47–0.53 M req/s on the pool against 4.4–6.1 M inline
(A). This is the cost of the new default for handlers that never block, not of A169 or A171;
`http-bench` gained `AKIO_H2_RUN_ON_POOL=0` to measure the inline path, and h2c benchmarks from
before 2026-11-25 compare with those numbers, not with the default.

**Follow-up: the costs removed (same-run A/B, 2026-11-26).** `A` is `c1dc3629` (the measurement
above: `main` with A169 and A171), `B` is branch `claude/perf-a169-a171-39c327` (`610587da` the
request checks from the HPACK decoder's classes, `815b2eba` the timer queues, `9698f872`
ADR-176). Same host, harness and pinning as above; 9 rounds, each revision built in its own
target directory, the order within a round reversed every other round, all under one `quiet.sh
run`. `pool` rows set `AKIO_H2_RUN_ON_POOL=1` (`A`'s default; `B` serves HTTP/2 inline by
default since ADR-176). `B slower` counts the rounds where `B` lost.

| Load | backend | A | B / A | per round | B slower |
|---|---|---:|---:|---|---:|
| h2c 64 × 16, handlers inline | epoll | 4,085,510 (±12%) | **1.117** | 1.118 (0.917–1.474) | 1 / 9 |
| h2c 16 × 128, handlers inline | epoll | 5,470,169 (±4%) | **1.135** | 1.139 (1.092–1.175) | 0 / 9 |
| h2c 64 × 16, handlers inline | io_uring | 4,271,564 (±11%) | **1.100** | 1.097 (0.843–1.138) | 3 / 9 |
| h2c 16 × 128, handlers inline | io_uring | 5,512,307 | **1.113** | 1.110 (1.092–1.125) | 0 / 9 |
| h2c 64 × 16 on the pool | epoll | 485,292 | 1.008 | 1.008 (0.999–1.012) | 1 / 9 |
| h2c 64 × 16 on the pool | io_uring | 496,692 | 1.009 | 1.008 (1.002–1.015) | 0 / 9 |
| client HTTP/1.1, 10 s timeout | epoll | 254,069 | **1.175** | 1.172 (1.156–1.194) | 0 / 9 |
| client HTTP/1.1, no timeout | epoll | 304,598 | 0.996 | 0.997 (0.980–1.012) | 6 / 9 |
| client h2, 10 s timeout | epoll | 288,978 | **1.114** | 1.113 (1.064–1.123) | 0 / 9 |
| client HTTP/1.1, 10 s timeout | io_uring | 283,997 | **1.124** | 1.123 (1.072–1.219) | 0 / 9 |
| client HTTP/1.1, no timeout | io_uring | 332,886 | 0.993 | 0.996 (0.963–1.060) | 6 / 9 |
| client h2, 10 s timeout | io_uring | 540,947 (±6%) | **1.691** | 1.687 (1.502–1.717) | 0 / 9 |

- **A169, h2c inline: +10–14%, more than the 7–9% A169 cost.** The decoder now works out each
  field's class (bad name byte, NUL/CR/LF, byte over 0x7F) with a 256-entry table as it reads a
  literal string, keeps it with the dynamic table entry, and has the static table's at compile
  time, so an indexed field (all of `h2load`'s from its second request on) is not scanned at all;
  the server then takes the text of the whole block from one UTF-8 check instead of one per name
  and value. `perf` on the inline 64 × 16 epoll server, twice each: `headers_complete`
  8.9–9.4% → 7.2–7.3% of the samples, `core::str::from_utf8` 2.8% → 0.9–1.0% (`h2load`
  4.03–4.05 → 4.52–4.56 M req/s). Multiplied with the 0.907–0.934 above, h2c inline is about
  2–4% above `main` before A169: the checks cost nothing now and the per-string UTF-8 calls they
  replaced are gone. Every refusal A169 added stays. Micro-benchmark (ignored test
  `h2::tests::request_head_cost`, decode plus checks per block, macOS, indicative): `h2load`'s
  block indexed 94 → 52 ns, as literals 122 → 82 ns; a browser's 14 fields indexed 445 → 164
  ns, as literals 559 → 290 ns. On the pool the checks never showed (+0.8%).
- **A171, the client timeout: its whole cost gone, not only A171's.** Each thread queues its
  timer adds and cancels on a queue of its own (an uncontended lock) and takes its keys from a
  block of its own; the timer thread is woken only for a job due before its next wake-up, or by
  a cancel that finds it asleep, and while messages flow it collects them every 10 ms (the
  longest a cancelled job, and what it captured, outlives its cancel). A 10 s timeout now costs
  the HTTP/1.1 client 1.6% on epoll (298,418 against 303,269 without one, `B`) and 3.3% on
  io_uring (319,353 against 330,401), against 16.6% and 14.7% on `A` in this run. The h2 client
  gains the most on io_uring (1.69×): the same two messages per request at its higher rate woke
  the timer thread over a million times a second on `A`, each wake-up a system call of an I/O
  thread that otherwise makes almost none.
- **h2c on the pool (ADR-176).** The pool path did not get cheaper, and cannot by much while
  each request crosses threads twice. `perf` on the pooled server (64 × 16, epoll, 0.45 M req/s):
  the top symbol is `Mutex::lock_contended` (5.7%), then the kernel's spin locks, wake-ups and
  system calls; no handler-side symbol reaches 1%. `perf stat` over 6 s: inline 24.0 CPU-s and
  70 context switches for 4.58 M req/s (0.87 µs of CPU per request), pooled 23.2 CPU-s and
  1.46 M context switches for 0.47 M req/s (8.3 µs per request, the pool threads sharing the
  server's 4 CPUs). `H2Config::run_on_pool` is off by default again (ADR-176): the clients'
  deadlock fix does not depend on it, no release had it on, and every other protocol serves
  inline by default.

### Engine budget and accepted-connection limit (ADR-172, ADR-173, same-run A/B, 2026-11-26)

Measured on gpu51 under `quiet.sh`: `tools/bench/http.sh plaintext,pipelined,h2` and
`tools/bench/echo.sh tcp,connect`, the server on CPUs 0–3 (4 threads), the client on 4–7,12–15
(8 threads), 8 s × 5 rounds with the servers alternating; medians of the rounds, requests/s
(echo: messages/s). `base` is `main` at `1b85fd83`, `new` the branch `claude/i79b-akio` at
`76a010c1`. *Off* runs `new` with neither setting (the default). *On* sets
`AKIO_BENCH_MAX_PENDING_BYTES=8589934592` and `AKIO_BENCH_MAX_ACCEPTED=1000000` on `new`, a
budget and a limit never reached, so what is measured is their bookkeeping: the watcher thread
summing the threads' gauges every 10 ms, the budget flag read on each read check and the count
compared on each accept. `base` has neither in both halves.

| Case | epoll base | epoll new | | io_uring base | io_uring new | |
|---|---:|---:|---:|---:|---:|---:|
| off: h1 plaintext × 256 | 730,820 | 732,822 | +0.3% | 872,490 | 872,535 | +0.0% |
| off: h1 pipelined 16 × 256 | 4,561,620 | 4,545,948 | −0.3% | 5,118,432 | 5,108,526 | −0.2% |
| off: h2c 64 conns × 16 streams | 482,181 | 481,695 | −0.1% | 494,126 | 492,523 | −0.3% |
| off: tcp echo 64 B × 256 | 780,722 | 782,371 | +0.2% | 911,222 | 908,218 | −0.3% |
| on: h1 plaintext × 256 | 731,749 | 732,286 | +0.1% | 866,911 | 871,013 | +0.5% |
| on: h1 pipelined 16 × 256 | 4,569,308 | 4,544,688 | −0.5% | 5,092,414 | 5,103,440 | +0.2% |
| on: h2c 64 conns × 16 streams | 482,820 | 481,642 | −0.2% | 494,193 | 493,351 | −0.2% |
| on: tcp echo 64 B × 256 | 771,930 | 779,771 | +1.0% | 907,883 | 899,778 | −0.9% |

No measurable change, off or on: every case is within 1%, inside the spread of its rounds (tcp
echo on io_uring, on: base 888,626–921,647, new 878,027–909,660).

The `connect` case (64 workers, each connecting, echoing 64 bytes and closing, in a loop) does
not measure the accept path on this host. Every server held 33.4k connections/s (base epoll
33,393, new epoll 33,407, base io_uring 33,417 off), the rate at which the client can reuse its
loopback ports from TIME_WAIT. The fourth server of each round (always new on io_uring) read
179k: each server listens on its own port, so by then the TIME_WAIT table is full
(`tcp_max_tw_buckets` 131072, `TcpExtTCPTimeWaitOverflow` 1.36 million in a replay), the kernel
stops keeping TIME_WAIT and the ports come back at once. Run on their own in reverse order the
four held 33,403 (new io_uring), 33,440 (base io_uring), 33,419 (new epoll) and 33,422 (base
epoll). The accepted-connection check is one subtraction and one comparison per accept; this
harness cannot resolve it.

### WebAssembly guest call (akit A180, ADR-125 W5, same-run A/B, 2026-11-26)

What one call of a WebAssembly plugin costs, apart from the gateway around it: fit's `headers`
plugin (a Go `wasip1` guest, `crates/akio-wasm/tests/guests/headers-go.wasm.gz`) called on one
warm instance with fit's ABI, `fit_on_request` for `/a`, which sets and deletes request fields and
adds three response fields: 8,193 WebAssembly instructions (8,815 on some calls, when Go's
runtime does more) and 9 host calls a call.
`cargo run --release -p akio-wasm --example wasm-bench` (`crates/akio-wasm/examples/wasm-bench.rs`)
times it and its parts: `entry` (an export returning a constant), `host` (a typed host function
called 1,000 times a call, the loop's cost taken off), `loop` (1,000 iterations of a
six-instruction loop: dispatch alone), and `pool` (the same call through an `InstancePool` of one
instance, `submit` to completion, one job at a time, so the instance's thread sleeps and is woken
every time). wazero is fit's `BenchmarkGuestCall` (`plugin/wasm`, fit at `b6c5cebf`, wazero 1.12,
Go 1.27.4) on the same `.wasm`, with its compiler (fit's setting) and its interpreter. gpu51 under
`quiet.sh`, CPUs 2–3, 5 rounds of 2 s per scenario with `base` and `new` alternating first;
medians, and the range of the per-round `new / base` ratios. `base` is `main` at `fdd95418` (its
code as at `6bcd8ad6`), `new` the branch `claude/a180-wasm-call-a00702`.

| Scenario | base | new | new / base | per round |
|---|---:|---:|---:|---|
| `headers`: a call of the Go guest | 9,089 ns | **5,068 ns** | **0.558** | 0.536–0.565 |
| `entry`: into the guest and out | 75 ns | 75 ns | 1.000 | 0.987–1.000 |
| `loop`: 12,001 instructions | 7,085 ns | 5,643 ns | 0.796 | 0.704–0.813 |
| a host call (`host` less `loop`, per call) | 27.8 ns | 17.5 ns | 0.629 | 0.627–0.651 |
| `pool`: `headers` submitted, to its completion | 15,672 ns | 11,782 ns | 0.752 | 0.724–0.756 |
| wazero, compiler (fit's runtime) | 3,520 ns | | | |
| wazero, interpreter | 41,700 ns | | | |

**Where the call went (`base`, perf on CPU 2).** 89% of the cycles in the interpreter's loop
(`Runtime::run`); about 3,000 register instructions dispatched a call, at about 15 cycles and 35
x86 instructions each, 440 branch mispredictions a call. Entering and leaving the guest is 75 ns;
the 9 host calls about 250 ns; a Go `c-shared` export starts no runtime per call (no WASI call
during a request) and no guest memory is copied but what the host functions read and write. So the
cost is the dispatches, and Go's code made many that did nothing an interpreter needs:
`i64.extend_i32_u` (184 a call), `i32.wrap_i64` before a load or store (about 230), a constant
materialized to be stored, returned or passed as a call's first argument (about 160), `Fuel` after every
taken branch (423 `Fuel` in all, 14% of the dispatches), `i64.eqz` twice before a `br_if`, and
`global.set` of a stack pointer just moved (126).

**What changed** (ADR-125, "As built: W5"): those sequences are folded or fused at translation,
branches take their target's fuel, and typed host functions run over slots, not `Value`s. A call
now dispatches about 2,000 instructions; branch mispredictions fell from 111 M to 17 M over a
2-second run. The `pool` row's hand-off (`pool` less `headers`, 6.6 µs before, 6.7 µs after) is
the idle thread's wake-up, unchanged: under akit's load an instance's thread mostly finds the next
job queued.

**Against wazero**: the call was 2.58 times wazero's compiler and is 1.44 times it now (72% of the
gap closed), and 8.2 times faster than wazero's interpreter. akit measured the plugin at 14.7 µs
of CPU a request against fit's 6.8 (M5); the call alone is 4.0 µs cheaper. A compiler tier is not
proposed: what is left is the interpreter's dispatch itself.

### Relay pacing helper (ADR-191, same-run A/B, 2026-11-29)

Measured on gpu51 (Ryzen 7 7800X3D, 16 CPUs, Linux 7.0) under `quiet.sh`, everything in one
process over loopback. `base` is `main` at `006a7945`, `new` the branch
`claude/adr191-relay-3d752c` at `a6608763`; 5 rounds (memory 3) alternating `base` and `new`,
medians. The SOCKS cases are `crates/akio-socks/examples/relay-bench.rs` (the same file built
against both trees): a SOCKS5 proxy with 2 I/O threads; *bulk*: 8 clients upload 256 KiB writes to
a sink, 5 s; *echo*: 32 clients each send 64 bytes and wait for them through the proxy from an
akio echo server (2 threads), 5 s; *memory*: the process's resident bytes per idle tunnel at 2,000
tunnels (both of its connections, the client sockets and the echo server included). CPU is the
whole machine's busy time. Work stealing is epoll's default; event loops set
`AKIO_DEFAULT_SCHEDULING=event-loops`.

| Case | work stealing base | new | | event loops base | new | | io_uring base | new | |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bulk, Gbit/s | 66.56 | 65.90 | −1.0% | 66.30 | 66.38 | +0.1% | 31.15 | 32.75 | +5.1% |
| bulk, CPU-s per GB | 0.387 | 0.386 | −0.3% | 0.389 | 0.386 | −0.8% | 0.748 | 0.739 | −1.2% |
| echo 64 B, round trips/s | 197,289 | 197,260 | −0.0% | 204,252 | 204,421 | +0.1% | 221,721 | 222,130 | +0.2% |
| echo 64 B, CPU-µs per round trip | 19.19 | 19.16 | −0.2% | 17.99 | 18.02 | +0.2% | 18.50 | 18.56 | +0.3% |
| memory per tunnel, bytes | 3,709 | 3,865 | +4.2% | 3,531 | 3,688 | +4.4% | 3,770 | 3,912 | +3.8% |

Throughput and CPU do not move: every case is inside the spread of its rounds (bulk on work
stealing: base 65.6–66.7, new 65.1–66.5; io_uring bulk, base 30.9–31.7, new 31.4–34.1, is
io_uring's usual ±7%). A tunnel costs about 155 bytes more: the relay itself (80 bytes and its
`Arc`), which `main`'s hand-written pacing did not keep (it had no "held" flag), and 16 bytes per
connection (`ConnInner` 496 → 512: the queue-threshold waiters and their fired list, each an
`Option<Box<..>>`). A first build was 500 bytes (13–16%) larger: 56 bytes per connection
(the waiters inline), the relay's directions padded to cache lines (192 bytes, allocated aligned)
and akio-socks's relay in an `Arc<OnceLock>` of its own; all three were removed before these
rounds.

**Slow reader, resume at half against resume at empty** (`crates/akio/examples/relay-slow.rs`, an
L4 relay over `akio::relay::Pending` with 2 I/O threads; a 2 GiB download from an upstream writing
as fast as it can to a client reading 64 KiB at a time; high watermark 256 KiB; `half`:
`low = high / 2`, `empty`: `low = 0`, which is what `on_drain` gave). Gbit/s, medians of 5:

| Client | work stealing empty | half | event loops empty | half | io_uring empty | half |
|---|---:|---:|---:|---:|---:|---:|
| sleeps 200 µs per MiB | 24.12 | 24.11 | 24.00 | 24.07 | 18.26 | 18.17 |
| reads as fast as it can | 33.56 | 33.73 | 34.40 | 34.40 | 14.83 | 14.86 |

No difference over loopback: the idle gap that resuming at empty leaves is covered by the
sockets' kernel buffers (several MiB on loopback), so the client never waits for it. The threshold
notification should matter where the outgoing socket's buffer drains faster than the relay
resumes (a link with a large bandwidth-delay product); that is not measured here.

### Half-close (ADR-191 phase 3, same-run A/B, 2026-11-29)

Measured on gpu51 (Ryzen 7 7800X3D, 16 CPUs, Linux 7.0) under `quiet.sh`, everything in one
process over loopback. `base` is `main` at `1e31d4fa`, `new` the branch
`claude/adr191-half-close-dc92ad`; 5 rounds alternating `base` and `new`, medians, 2 I/O threads.
*SOCKS bulk* and *SOCKS echo* are `crates/akio-socks/examples/relay-bench.rs` as in the previous
section (8 and 32 clients); *churn* and *echo* are `crates/akio/examples/eof-bench.rs` (the same
file built against both trees), an akio echo server whose handler has no `on_eof`: *churn*, 16
clients that each connect, send 64 bytes, shut their send direction and read the echo until the
server closes, over and over (every connection ends at an end of stream, so this is the path
phase 3 changed); *echo*, 32 clients doing 64 B round trips on one connection. CPU is the whole
machine's busy time, the clients included.

| Case | work stealing base | new | | event loops base | new | | io_uring base | new | |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SOCKS bulk, Gbit/s | 69.10 | 68.90 | −0.3% | 69.04 | 68.10 | −1.4% | 37.14 | 37.48 | +0.9% |
| SOCKS bulk, CPU-s per GB | 0.379 | 0.378 | −0.3% | 0.379 | 0.385 | +1.6% | 0.695 | 0.696 | +0.1% |
| SOCKS echo 64 B, round trips/s | 196,526 | 196,533 | +0.0% | 204,043 | 203,893 | −0.1% | 221,522 | 222,136 | +0.3% |
| SOCKS echo, CPU-µs per round trip | 19.32 | 19.38 | +0.3% | 18.12 | 18.16 | +0.2% | 18.65 | 18.51 | −0.8% |
| churn, connections/s | 32,840 | 32,839 | −0.0% | 32,858 | 33,026 | +0.5% | 33,554 | 33,595 | +0.1% |
| churn, CPU-µs per connection | 331.1 | 328.2 | −0.9% | 320.2 | 320.1 | −0.0% | 321.4 | 319.3 | −0.7% |
| echo 64 B, round trips/s | 378,724 | 378,179 | −0.1% | 403,543 | 401,006 | −0.6% | 471,435 | 472,736 | +0.3% |
| echo, CPU-µs per round trip | 8.57 | 8.55 | −0.2% | 8.21 | 8.31 | +1.2% | 7.83 | 7.85 | +0.3% |

No case moves beyond the spread of its rounds (the largest, SOCKS bulk on event loops: base
68.8–70.7, new 67.7–69.0 Gbit/s). The read and write paths are unchanged; the end of stream costs
one more lock of the write state (`note_peer_eof`) and a virtual call, which the churn rate does
not show.

### Client responses with the server's chain (akit A277, ADR-193, same-run A/B, 2026-11-29)

Measured on gpu51 under `quiet.sh`. ADR-193 adds one `Arc` clone per response on a TLS connection
(the `Option` of a plain one after its first response) and 16 bytes to `ClientResponse` and
`ResponseHead`. `A` is `main` at `da1bb10a`, `B` the branch at `a690669a` (the same client code as
landed); `crates/akio-http/examples/client-bench.rs 5 64 2 <backend> <h1|h2>` on CPUs 2–9
(64 request loops, 2 client and 2 server threads, plaintext over loopback, no timeout), 9 rounds,
the order within a round reversed every other round. Medians; `per round` is the median of the
per-round B/A ratios, with their range.

| Load | backend | A, req/s | B / A | per round |
|---|---|---:|---:|---|
| client HTTP/1.1 | epoll | 304,637 | 0.998 | 0.994 (0.981–1.009) |
| client HTTP/1.1 | io_uring | 327,232 | 1.005 | 1.014 (0.986–1.042) |
| client h2 | epoll | 326,610 | 0.998 | 1.000 (0.988–1.007) |

No change outside the rounds' spread.

### ADR-184 to 190: the measurement debt (same-run A/B, 2026-11-29)

Measured on gpu51 (Ryzen 7 7800X3D, 16 CPUs, Linux 7.0) under `quiet.sh`, each case a fresh process
with its server and clients in it over loopback, 2 I/O threads unless stated. Each A/B compares the
commit before an ADR (`base`) with the ADR's commit (`new`), so that only that change differs; the
same harness file is built against both trees (`--cfg akio_new` adds variants only the new tree
has). 5 rounds alternating the order (9 or 11 where noted), medians; *per round* is the median of
the per-round new/base ratios with their range. CPU is the whole machine's busy time unless it
says *server*, the server's I/O thread alone. Host note: `net.core.rmem_max` and `wmem_max` read
7,500,000 (not the 16,777,216 of `/etc/sysctl.d/99-fib-test.conf`) through all of these runs but
the confirmation batch at the end, and other sessions' test processes ran outside the benchmark
lock in some of them (load averages up to 12 at the end of a few batches; the alternation spreads
that over both sides). Harnesses:
`crates/akio-h3/examples/wsq-bench.rs`, `crates/akio-turn/examples/turn-ab-bench.rs`,
`crates/akio-webrtc/examples/rtp-fwd-bench.rs`, `crates/akio-http/examples/ws-late-bench.rs`,
`crates/akio/examples/bigsend-bench.rs`, with `crates/akio/examples/eof-bench.rs` and
`crates/akio-h3/examples/quic-bench.rs`.

**ADR-184 (a WebSocket ended at once) and ADR-185 (QUIC handshake bounds).** `base` `6151f5c5`,
`new` `19570f29` (both ADRs). WebSocket echo: 32 connections, 64-byte messages, one in flight
(`ws`) or 16 (`ws-pipe`); HTTP/3 always runs on the UDP loop.

| Case | base | new | per round |
|---|---:|---:|---|
| ws HTTP/1.1, work stealing, msgs/s | 406,688 | 405,048 | 0.995 (0.991–0.997) |
| ws HTTP/1.1, event loops | 406,906 | 404,912 | 0.995 (0.993–1.002) |
| ws HTTP/1.1, io_uring | 410,329 | 406,890 | 0.993 (0.989–0.998) |
| ws HTTP/2 (h2c), epoll | 219,329 | 218,590 | 0.994 (0.992–1.000) |
| ws HTTP/2, io_uring | 215,454 | 214,547 | 0.996 (0.995–1.000) |
| ws HTTP/3 | 329,373 | 328,451 | 0.995 (0.994–1.007) |
| ws-pipe HTTP/1.1, epoll (9 rounds) | 5,434,640 | 5,403,630 | 0.994 (0.991–1.007) |
| ws-pipe HTTP/1.1, io_uring (9 rounds) | 5,420,660 | 5,360,150 | 0.985 (0.976–0.998) |
| ws-pipe HTTP/2 | 2,160,760 | 2,176,730 | 1.009 (0.988–1.038) |
| ws-pipe HTTP/3 | 2,451,460 | 2,497,400 | 1.025 (0.944–1.101) |
| QUIC echo 64 B, round trips/s | 340,515 | 337,634 | 0.996 (0.987–1.007) |
| QUIC bulk 2 GiB, Mbit/s | 19,220 | 19,140 | 1.001 (0.989–1.010) |

HTTP/1.1 WebSocket echo costs 0.5–1.5% (CPU per message +0.3 to +1.5%), consistently below 1 in
every round: the session's one more atomic flag per read and per message. HTTP/2, HTTP/3 and QUIC
do not move. *Initial flood* (`wsq-bench flood 30 1024 300`: 300 Initials a second, never
completed, from 1,024 loopback addresses, while 4 legitimate clients dial, echo a byte and close):
the server held at most 4,948 connections on `base` (a stalled handshake lives until the 30 s idle
timeout; a Retry from 4,096) and 3,826 on `new` (the 10 s handshake timeout); legitimate handshakes
9,778 against 9,683 a second (0.990), none failed; resident memory rose 2.07 against 2.04 GB on
both (most of it the 290 thousand legitimate connections' churn, not the flood; worth its own
look). The *handshake rate* could not be compared: `quic-bench handshakes` closes each client
inside `on_connected`, the server never sees that close, and every connection stays a handshake
until a timeout, so a run measures how fast the server's table fills: `base` stops at
`max_connections` (10,000 in about 4 s), `new` at `max_handshakes` (8,192 + 8 in flight), also with
a 1-second window. Pre-existing (the client side or the bench), not caused by ADR-185.

**ADR-186 (TURN: live settings, hooks, port range).** `base` `a8171fda`, `new` `2b75ffcb` (A256–A258).

| Case | base | new | per round |
|---|---:|---:|---|
| relay, 8 pairs, 100-byte datagrams/s (14 rounds) | 143,067 | 133,740 | 0.967 (0.81–1.30) |
| allocations/s (8 clients, Allocate + Refresh 0) | 84,145 | 83,853 | 0.997 (0.964–1.031) |
| refreshes/s | 349,198 | 352,059 | 1.004 (0.752–1.055) |
| TURN over TCP, 1,000-byte ChannelData, MB/s | 429.6 | 489.8 | 1.140 (0.884–1.283) |
| `stats()` with 100k allocations, µs | 0.02 | 139.7 | (walks them: 1.4 ns each) |

On `new` only: relay with an `on_relay` hook 138,776 and with `on_event` 141,998 datagrams/s (no
hook: 145,779 in the same rounds); allocations with `on_event` 84,044/s (3.1 million events);
allocations with a 2,000-port relay range left free 82,241/s, with all but 32 of its ports bound by
other sockets 499/s (each allocation tries the held ports in turn: a bind per port), none refused.
The relay benchmark (both directions blasted, drops included) spreads ±15% between rounds even
with 9 rounds of `turn-relay-bench` beside it (median 0.975); a few percent from the per-datagram
work ADR-186 added (a second allocation lookup to count the bytes) cannot be told from that
spread. A trial that removed the second lookup showed no difference either (11 rounds against
`main`: 0.967 and 1.008 by medians, both benchmarks) and was not kept.

**ADR-187 (RTP forwarding, REMB).** `base` `a8171fda`, `new` `625b8ea1`. RTP-mode receive (8 kB
VP8 frames as `webrtc-bench media`): 177,369 against 176,799 packets/s (0.997), server CPU per
packet 3.04 against 3.06 µs (+0.7%); io_uring alike (0.995). A receiver with a REMB cap: 176,976
against 176,881 packets/s without (one REMB a second seen by the publisher). Forwarding (one
publisher's VP8 and Opus, 60,000 forwarded packets a second, server on one I/O thread), server CPU
per forwarded packet, `new`:

| Viewers | frame stopgap (`on_media_data` + `write_media`) | `write_rtp` | `write_rtp` after the fix |
|---:|---:|---:|---:|
| 1 | 6.11 µs | 6.19 µs | 6.23 against 6.29 on `main` (0.983) |
| 10 | 4.58 µs | 4.83 µs | 4.70 against 4.83 (0.971) |
| 100 | 4.85 µs | 5.32 µs | 5.20 against 5.32 (0.977) |

`write_rtp` cloned the line's whole `CodecParams` (an `fmtp` string and five feedback names) per
packet and viewer; it now copies the payload type and clock (ADR-187 update, `f51493c3`; the last
column is a 5-round A/B of that commit against `main`). NACK storm: the harness's late inserts
(every tenth video packet written about 30 ms late) drew no retransmission on gpu51 (0 resent), so
the history's binary search under NACKs is not measured; the late inserts alone cost 5.00 against
4.88 µs per forwarded packet.

**ADR-188 to 190 (io_uring close resets, WebSocket late queue, akio-buf caches).** `base`
`ec7cb8ce`, `new` `ede91bbc` (the three consecutive commits); bisected with `b238a1d7`
(188 and 189 without 190).

| Case | base | new | per round |
|---|---:|---:|---|
| churn on io_uring (connect, 64 B, shutdown, read to close), conns/s | 33,676 | 33,237 | 0.989 (0.984–1.003) |
| HTTP/1.1 `Connection: close`, io_uring, conns/s | 95,768 | 94,497 | 0.987 (0.977–0.994) |
| HTTP/1.1 `Connection: close`, epoll | 97,171 | 97,445 | 1.010 (0.990–1.017) |
| ws echo, epoll / io_uring, msgs/s | 372,826 / 465,372 | 371,689 / 463,795 | 1.000 / 0.997 |
| ws-pipe echo, epoll / io_uring | 2,266,720 / 2,325,240 | 2,271,440 / 2,337,670 | 1.000 / 1.005 |
| broadcast from 2 threads into 32 reading sessions, epoll, msgs/s | 185,716 | 146,690 | **0.804 (0.777–0.830)** |
| the same, io_uring | 372,962 | 371,864 | 0.998 (0.962–1.013) |
| 16 KiB pieces queued, work stealing, Gbit/s | 53.65 | 53.66 | 0.997 |
| 64 KiB pieces, work stealing | 108.03 | 108.08 | 0.995 |
| 256 KiB pieces, work stealing | 124.20 | 93.02 | **0.750 (0.737–0.762)** |
| 256 KiB pieces, event loops | 123.15 | 106.09 | **0.835 (0.777–0.873)** |
| 64 KiB pieces, io_uring | 109.25 | 58.29 | **0.538 (0.522–0.540)** |

ADR-188 costs io_uring's short connections about 1.3% (one cancel entry and a map entry per close
of a connection whose receive is armed); epoll does not move. Churn on epoll is not in the table:
its rate depends on the host's TIME_WAIT state, not on the build (the second epoll churn run of
every round ran at 85k connections/s whichever side it was, the first at 33k; in the 33k runs base
32,752 and new 33,000).

Two regressions, both fixed:

- *Large queued sends* (`bigsend-bench`: 16 connections each keep 2 MiB of exact class-size
  pieces queued and refill from `on_drain`) — ADR-190 (the bisect point was flat: 256 KiB 1.007,
  io_uring 64 KiB 1.004). Four 64 KiB buffers (one of 256 KiB) kept per thread sent each draining
  queue's burst back to glibc, which faulted the pages in again on the refill: 2.46 million minor
  faults in a 3-second run against 16 thousand. Fix `c6ece199` (ADR-190 update): 64 buffers per
  class per thread again, and the classes of 16 KiB and more share one 8 MiB budget for the
  process. Against `main`: 256 KiB +35% (work stealing) and +15% (event loops), io_uring 64 KiB
  +86%, the rest unchanged; `relay_memory` on gpu51 rises 9.9–10.9 MiB under work stealing (bound
  16 MiB), 5.8–6.2 on event loops, 2.4–3.4 on io_uring.
- *Broadcast into reading sessions* — ADR-189 (bisect: 0.789 on work stealing, 0.783 on event
  loops). Each read's `begin_batch` read the connection's room (its write lock, held by a
  broadcasting thread across a direct write) while holding the late lock. A first try that only
  stopped late sends from reading the room did nothing (0.987); reading the room before the late
  lock (`b6fe92e4`, ADR-189 update) gave +16% (work stealing) and +22% (event loops) against
  `main`, io_uring and echo unchanged.

*Confirmation* (the branch with the three fixes against `main` and against `ec7cb8ce`, 5 rounds
each; this batch ran after the host's `rmem_max`/`wmem_max` went back to 16,777,216, so compare
only within it):

| Case | `main` | fixed | per round | `ec7cb8ce` (before ADR-188) | fixed | per round |
|---|---:|---:|---|---:|---:|---|
| broadcast, work stealing, msgs/s | 147,600 | 163,300 | 1.112 (0.664–1.242) | 156,300 | 160,000 | 0.859 (0.795–1.098) |
| broadcast, event loops | 109,700 | 140,300 | 1.309 (0.888–1.663) | 162,300 | 161,800 | 0.905 (0.781–1.142) |
| broadcast, io_uring | 376,200 | 370,400 | 0.991 (0.915–1.096) | | | |
| ws echo / ws-pipe, epoll | 360,400 / 2,162,000 | 360,600 / 2,181,000 | 1.001 / 1.003 | | | |
| 256 KiB pieces, work stealing, Gbit/s | 91.56 | 123.5 | 1.352 (1.307–1.371) | 125.2 | 124.5 | 0.984 (0.943–1.010) |
| 256 KiB pieces, event loops | 123.5 | 123.7 | 1.002 (0.969–1.189) | 126.2 | 124.1 | 0.985 (0.978–0.989) |
| 64 KiB pieces, io_uring | 58.46 | 107.0 | 1.856 (1.527–1.885) | 108.0 | 108.2 | 1.001 (0.989–1.004) |
| 16 KiB pieces, work stealing | 52.40 | 52.61 | 1.004 | | | |
| 64 KiB pieces, 64 connections on 8 threads | 348.2 | 351.0 | 1.008; peak RSS 30.9 → 34.0 MiB | | | |
| forwarding to 10 / 100 viewers, server µs per packet | 5.69 / 5.73 | 5.54 / 5.71 | 0.974 / 0.989 | | | |

The large sends are back at the rates before ADR-190. The broadcast is back by its medians
(1.02 and 1.00 of the rate before ADR-189), though the rounds of that load spread widely on a host
whose other sessions' tests ran beside it (load average 6–8 during this batch).

**Follow-ups (2026-11-29, later the same day).** These batches ran with `rmem_max`/`wmem_max` at
16,777,216 and `ulimit -n 65536`. A first try of the TURN-range and the 32-in-flight handshake
cases ran with the shell's 1,024 descriptors, failed on them, and is not used.

- *The Initial flood's 2 GB.* The flood was not the cause: 300 Initials a second from 1,024
  addresses cost 88 MB for about 3,000 held handshakes. The legitimate clients were. About 9,500
  dials a second, each from a new port, each left a UDP peer on the server (about 10 KiB) until
  `udp_idle_timeout`, up to `udp_max_peers`. Fixed in `5928687d` (ADR-185 update): a peer's
  socket closes with its last connection. Clients alone, 10 s, shared host: before, +1.36 GB and
  9,400 handshakes a second; after, +89 MB, flat, and 10,400.
- *Handshake rate.* `quic-bench handshakes` closed each client inside `on_connected`. The server's
  connection then closed before its confirmation and, before `8a53ce9a`, kept its handshake slot
  while it drained (about 3 s). The bench now closes after a one-byte round trip (`4e735d60`).
  Handshakes per second, 9 rounds:

| Dials in flight | `6151f5c5` | `19570f29` (ADR-185) | per round | `main` | with the fixes | per round |
|---:|---:|---:|---|---:|---:|---|
| 8 | 10,370 | 10,350 | 0.999 (0.980–1.010) | 10,330 | 11,570 | 1.121 (0.501–1.141) |
| 32 | 11,170 | 11,130 | 0.991 (0.982–1.019) | 11,190 | 12,380 | 1.099 (0.884–1.131) |

  ADR-185's bounds cost nothing per handshake. The fixes add 10–12%, the peers' sockets no longer
  piling up in the listener's table.
- *TURN port range nearly full.* With 2,000 ports and all but 32 held by other sockets:
  509 → 9,966 allocations a second (`0c0aef02`, ADR-186 update, 7 rounds against `main`; per
  round 16.9–22.2×). A free range 0.98× (0.873–1.023) and no range 0.98× (0.963–1.000, a path the
  change does not touch) are the runs' spread.
- *NACK storm.* `rtp-fwd-bench nack` now puts the viewers behind a UDP relay in the process that
  drops every tenth VP8 packet toward each viewer; a counter decides. Every drop was NACKed and
  resent (4,500 a second each), and all 60,000 packets a second arrived. Server CPU per forwarded
  packet, 5 rounds:

| Viewers | no drops | every 10th dropped | and every 10th written late |
|---:|---:|---:|---:|
| 10 | 4.70 µs | 5.08 µs | 5.26 µs |
| 100 | 5.23 µs | 5.63 µs | |

  A retransmission costs the server about 5 µs: the NACK's receive and decryption, the history
  lookup, the RTX packet's encryption and send. The late inserts (binary search) add 0.18 µs per
  forwarded packet.

### Older rows: HTTP client and server ADRs, regexps, KCP, protobuf, sniffing (same-run A/B, 2026-11-29)

Measured on gpu51 under `quiet.sh` (`rmem_max`/`wmem_max` 16,777,216, `ulimit -n 65536`). Each A/B
compares an ADR's commit with its parent, 7 rounds alternating the order; medians, and the median of
the per-round ratios with their range. Server rates: `http-bench` (4 threads, CPUs 0–3) under
`h2load` (CPUs 4–7, 12–15; 64 connections, pipelined 16, h2c 64 × 16 streams, 5 s per run, a fresh
server each), server CPU per request from `/proc`. Client rates: `client-bench 5 64 2` (64 request
loops, plaintext over loopback).

| ADR | Load | parent | commit | per round |
|---|---|---:|---:|---|
| 110 (h2 client streams) | client h2, req/s | 271,000 | 268,500 | 0.996 (0.984–1.014) |
| | client HTTP/1.1 | 266,400 | 266,900 | 0.998 (0.986–1.038) |
| 111 (h2 client timeouts) | client h2, no timeouts | 269,900 | 271,300 | 1.007 (0.989–1.014) |
| | client h2, 10 s timeouts | 244,300 | 239,500 | 0.981 (0.940–0.997) |
| 113 (101 hand-over, h2 tunnels) | client HTTP/1.1, epoll | 269,900 | 266,600 | 0.981 (0.972–1.015) |
| | client HTTP/1.1, io_uring | 281,000 | 283,200 | 0.998 (0.987–1.035) |
| 112 (stream coding, compressed copies) | HTTP/1.1 / pipelined / h2c, req/s | 733,800 / 5,602,000 / 4,448,000 | 730,300 / 5,581,000 / 4,549,000 | 0.998 / 1.001 / 1.016 |
| 116 (body taps, outer filters) | HTTP/1.1 / pipelined / h2c | 739,200 / 5,560,000 / 4,509,000 | 735,400 / 5,521,000 / 4,553,000 | 0.995 / 0.993 / 1.014 |
| | streamed response, 16 × 4 KiB, resp/s | 114,200 | 114,500 | 1.003 (0.983–1.019) |
| 118 (trusted PROXY peer) | HTTP/1.1 / pipelined / h2c | 744,700 / 5,574,000 / 4,506,000 | 740,200 / 5,550,000 / 4,566,000 | 0.995 / 1.002 / 1.012 |
| 157 (`Connection: close`, `limit_body`, sized streams, `Request::local`) | HTTP/1.1 / pipelined / h2c | 729,300 / 5,359,000 / 485,400 | 730,600 / 5,340,000 / 485,000 | 1.002 / 0.997 / 0.998 |
| | HTTP/3 (`quic-bench h3 5 64`) | 749,100 | 737,000 | 0.980 (0.963–1.035) |
| | 4 MB uploads, req/s | 9,337 | 9,246 | 0.986 (0.891–1.059) |
| | 4 MB downloads in 16 KiB writes, chunked | 4,149 | 4,153 | 1.001 (0.994–1.005) |

No ADR here moves a request rate beyond its rounds' spread. Server CPU per request is within
±1.4% in every case. The h2c rate at ADR-157's commits (485,000) is the pool path HTTP/2
handlers took then (ADR-176 made them inline); it is the same in both. Variants only the
commits have:
- ADR-116: a tapped stream is 112,500 responses a second, 1.7% under the untapped one (a
  lock per write).
- ADR-157: uploads with `limit_body` set make 8,823 a second against 9,246 without, inside the
  uploads' spread (0.891–1.059).
- ADR-157, a sized streamed download (`Content-Length`): 3,668 a second against 4,153 chunked,
  with 7.4% less CPU per MB. The server sends the same (about 14.9 KB per send). The bench's
  in-process client reads a sized body so cheaply that it wakes for each piece: 3.2 times the
  receives and 4 times the context switches of the chunked run, whose client finds about 66 KB
  waiting per receive. Not a server cost. Checked again on `main`: the same.
- ADR-111's timeouts cost 1.9% of the h2 client's rate (a clock read and an atomic store per
  DATA frame, a timer job per request). Without them the rate is unchanged.

**Regexps (ADR-115, `codec-bench`).** `is_match` of the route and log-filter patterns is
unchanged between `c5cf4353` and `26c500b5`, within 1 ns on every pattern. Compiling a pattern is
2–5% slower (the second program). `captures` and `replace_all` (`codec-bench captures`, on main)
against the `regex` crate on a 44-byte path:

| Case | akio-regex | regex | ratio |
|---|---:|---:|---:|
| captures, 2 groups | 1,274 ns | 185 ns | 6.9 |
| captures, 3 named groups | 862 ns | 153 ns | 5.6 |
| captures, 2 groups (unanchored pairs) | 856 ns | 146 ns | 5.9 |
| replace_all `<$1>` | 2,049 ns | 568 ns | 3.6 |
| replace_all `${2}:${1}` | 2,022 ns | 421 ns | 4.8 |

The groups came from the Pike VM. Since M15-T10 a bounded backtracker finds them on texts short
enough (instructions × (length + 1) ≤ 256 Ki bits), as Go and `regex` do. Same run, base
`825835a0` against it, medians of 3 alternating rounds
([bench/results/regex-backtrack-2026-12-08](../bench/results/regex-backtrack-2026-12-08/report.md)):

| Case | before | after | speedup | regex | after / regex |
|---|---:|---:|---:|---:|---:|
| captures, 2 groups | 1,259 ns | 280 ns | 4.5 | 201 ns | 1.39 |
| captures, 3 named groups | 835 ns | 164 ns | 5.1 | 156 ns | 1.05 |
| captures, 2 groups (unanchored pairs) | 818 ns | 271 ns | 3.0 | 145 ns | 1.87 |
| replace_all `<$1>` | 2,064 ns | 942 ns | 2.2 | 575 ns | 1.64 |
| replace_all `${2}:${1}` | 1,931 ns | 662 ns | 2.9 | 420 ns | 1.58 |

What is left: an unanchored search tries each start in turn, where `regex` first finds the match
with its lazy DFA; no hot path in akio uses groups.

**KCP (`kcp-bench` against kcp-go v5, `go run . bench` in `tools/interop/kcp`).** Both sides run
kcptun's fast3 (nodelay 1, interval 10 ms, resend 2, no congestion control) with 1,024-segment
windows and a 1,400-byte MTU, client and server in one process over loopback. Bulk: 512 MB in
16 KiB messages. Echo: 64 bytes, 64 in flight, 10 s. Medians of 3:

| Crypt, FEC | akio Mbit/s | kcp-go Mbit/s | akio retransmissions | kcp-go | akio echo msg/s | kcp-go | akio µs CPU/msg | kcp-go |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none at all | 3,595 | 3,590 | ~115,000 | 0 | 249,000 | 252,000 | 9.5 | 16.9 |
| `none` (nonce + CRC) | 2,334 | 3,556 | ~260,000 | 0–392 | 192,000 | 251,000 | 12.8 | 16.9 |
| `aes` | 1,213 | 2,412 | ~305,000 | 0–9 | 184,000 | 245,000 | 13.3 | 17.0 |
| `none`, FEC 10/3 | 916 | 2,602 | ~345,000 | 359–480 | 150,000 | 187,000 | 15.6 | 22.3 |
| `aes`, FEC 10/3 | 726 | 1,793 | ~375,000 | 0–99 | 144,000 | 181,000 | 16.3 | 22.4 |

(akio's retransmissions are halved from the runs' printed sums, which counted the fast ones twice,
fixed in `a3b7058e`.)
- akio-kcp uses 25–45% less CPU per echoed message.
- Its bulk transfer falls behind as soon as a crypt or FEC layer adds work per datagram. That is
  not the crypt's cost: its sockets drop datagrams at the receive buffer (15,000–26,000 per run,
  `RcvbufErrors`, against about none for kcp-go). Every drop is then retransmitted many times
  over, on timeouts as much as on fast resends: with fast resend off it still made 195,000
  timeout retransmissions for 15,000 drops, at 210 Mbit/s.
- kcp-go reads in batches on a goroutine of its own, apart from processing, and kcptun runs with
  4 MiB socket buffers. akio-kcp processes each datagram on the I/O thread that reads it, with
  the system's default 256 KiB buffers, and there is no way to set them.
- Open: socket buffers for akio-kcp's sockets (a setting, kcptun's default), then a look at why a
  drop costs that many retransmissions.

**Protobuf (`protobuf-test --example pb-bench`, akio-protobuf against prost 0.13).** Medians of 3:

| Message | size | encode akio | encode prost | decode akio | decode prost |
|---|---:|---:|---:|---:|---:|
| Point (2 varints) | 17 B | 12 ns | 19 ns | 18 ns | 12 ns |
| Feature (string + message) | 79 B | 18 ns | 27 ns | 44 ns | 44 ns |
| AllTypes (scalars, repeated, maps, nested) | 602 B | 312 ns | 504 ns | 1,455 ns | 1,753 ns |

akio encodes in 0.6–0.65 of prost's time and decodes larger messages faster (0.83). The smallest
message decodes 6 ns slower.

**Protocol sniffing (`akio-mux --example sniff-bench`).** A rule's decision takes 2.5–27 ns on
first bytes (119 ns with a ClientHello's SNI parsed). A six-route table (an SNI route first)
takes 19–127 ns. A PROXY header parses in 12 ns (v2) or 116 ns (v1). Accepting through a mux
(a TLS route first, then the protocol's) against the same handler served directly, connect +
64 bytes + close, 16 clients, 3 rounds: raw 100,500 against 100,300 connections a second, HTTP
96,400 against 96,300, CPU per connection within 1%. Once per connection, the sniff does not
show.

### KCP: a receive batch acknowledged together (2026-11-30, same-run A/B against kcp-go)

The akio-kcp gap above came from the acknowledgments, not from socket buffers or the crypt.
A session fed each datagram on its own and flushed after it, so every data datagram drew an ACK
datagram of its own (24 bytes), and every ACK made the sender flush again. Datagrams went out
in roughly twice the number they needed to, each a system call on the I/O thread that also
reads the socket. The receive buffers overflowed under bulk transfers, and each drop cost
retransmissions. kcp-go gathers the ACKs in its interval flush, about 57 to a datagram. Now,
on a connection whose UDP loop reports the end of its receive batches (`on_batch_end`: epoll,
io_uring and kqueue), the batch's datagrams are fed without flushing, and what they made due
goes out once at the batch's end (`82516a26`). A message the handler sends still flushes at
once.

Measured on gpu51 under `quiet.sh`, 3 rounds, medians; same settings as above (fast3, 1,024
windows, MTU 1,400, one process over loopback). `main` is `0fa15521`; drops are the host's
`RcvbufErrors` during the run.

| Load | `main` | fixed | kcp-go v5 |
|---|---:|---:|---:|
| bulk 512 MB, no crypt, Mbit/s | 3,492 | 20,640 | 3,902 |
| CPU per MB | 3.20 ms | 0.90 ms | 5.51 ms |
| fast retransmissions / drops | 115,107 / 6,984 | 3,248 / 209 | 0 / 0 |
| bulk, `aes`, Mbit/s | 1,303 | 3,037 | 2,445 |
| CPU per MB | 7.71 ms | 3.96 ms | 7.14 ms |
| fast retransmissions / drops | 307,013 / 19,548 | 148,751 / 10,214 | 0 / 0 |
| bulk, `aes` + FEC 10/3, Mbit/s | 759 | 1,175 | 1,800 |
| CPU per MB | 13.50 ms | 8.89 ms | 9.65 ms |
| fast retransmissions / drops | 345,241 / 23,929 | 257,630 / 19,354 | 0–857 / 0–1,117 |
| echo, 64 B × 64 in flight, no crypt, msg/s | 249,263 | 450,806 | 252,521 |
| CPU per message | 9.52 µs | 4.54 µs | 16.87 µs |
| echo, `aes` + FEC 10/3, msg/s | 145,807 | 237,589 | 181,125 |
| CPU per message | 16.19 µs | 8.75 µs | 22.45 µs |

With the fix, akio-kcp is ahead of kcp-go everywhere except bulk transfers with FEC: 0.65× of
kcp-go there, and still dropping about 20,000 datagrams a run. Variance on the fixed side's
plain bulk run is wide (12.4–21.2 Gbit/s), all far above `main`. A second change was tried, a
fast retransmission repeated only a smoothed RTT after the previous one. It made no consistent
difference (FEC bulk 1,213–1,240 against 1,135–1,198 Mbit/s; the others equal) and was not kept.
Test: `tests::a_batch_is_acknowledged_together`. 64 data segments fed as one batch are
acknowledged in 2 datagrams; fed with a flush after each, 64. The next section closes the
remaining FEC gap (M15-T56).

### KCP: FEC bulk drops gone, ahead of kcp-go (2026-12-19, M15-T56)

The remaining 0.65× gap above is closed. Same-run on gpu51 under `quiet.sh`, 3 rotating rounds
(2026-12-19T04:49:46Z–04:54:38Z): base `main` `dd1bf4fcfc`, candidate `394378cfd`, and kcp-go
v5.7.4. Bulk is 512 MB in 16 KiB messages; echo is 64 B × 64 in flight for 5 s; all five
crypt/FEC cells run, with base and candidate built from the same `kcp-bench` source. Drops are
the host's `/proc/net/snmp` `Udp.RcvbufErrors` delta around each process; retransmissions are
akio's timeout + fast counts or kcp-go's reported `RetransSegs`.

| Bulk | `main` | fixed | kcp-go v5 | CPU ms/MB main → fixed | RcvbufErrors main → fixed | retrans main → fixed |
|---|---:|---:|---:|---:|---:|---:|
| plain, 0/0 | 19,547 | 19,486 | 3,298 | 0.96 → 0.96 | 107 → 78 | 1,468 → 1,036 |
| `none`, 0/0 | 8,497 | 10,910 | 3,000 | 1.62 → 1.33 | 1,348 → 184 | 21,455 → 3,193 |
| `aes`, 0/0 | 3,043 | 3,171 | 2,158 | 4.06 → 3.83 | 10,351 → 9,728 | 150,866 → 143,341 |
| `none`, FEC 10/3 | 2,137 | **4,119** | 2,224 | 5.04 → **3.63** | 11,212 → **0** | 152,485 → **0** |
| `aes`, FEC 10/3 | 1,164 | **2,372** | 1,630 | 9.06 → **5.86** | 16,008 → **0** | 212,130 → **0** |

Echo (msg/s, main → fixed → kcp-go): plain 423,831 → 419,032 → 208,393; `none` 331,567 →
350,078 → 208,055; `aes` 306,434 → 322,680 → 206,632; `none` FEC 10/3 245,855 → 277,281 →
159,231; `aes` FEC 10/3 226,414 → 245,380 → 155,261. Echo CPU/msg falls 6–11% on the crypt/FEC
cells and is level on plain (4.78 → 4.85 µs). Plain bulk is level (0.997×) and plain echo is
level within noise (0.989×); every other bulk and echo cell improves, and the candidate beats kcp-go v5 in all ten measured cells
(1.455–5.908×).

The gap was CPU on the per-datagram path, not the kernel's socket-buffer size: main dropped
11,212–16,008 FEC datagrams a run and made 152,485–212,130 retransmissions; the fixed tree drops
and retransmits none, without changing a socket-buffer setting or adding an API. `akio-kcp` now
uses a 64 KiB GF(2^8) multiply table for RS encode/reconstruct, four reusable decoder sets whose
shard buffers survive between groups (present bitmask, no per-group Vec allocations), in-place
crypt-header trimming and borrowed CRC-checked `none` datagrams, a thread-local 1 KiB batch of
OS nonces (pid-checked across fork), and FEC-scoped corked batches of large `Session::send`
flushes (outside handlers and with the receive-batch cork intact). With that last item removed,
the same-run no-batch ablation (`793a8378e`) measured aes FEC 10/3 1,477 vs 1,138 Mbit/s
(1.298×) with 15,937 drops and 217,681 retransmits, and none FEC 10/3 2,830 vs 2,015 (1.404×)
with 7,201 drops; this is what the scoped send batching fixes. No public API, dependency or wire
format changed. The full tables and reproduction are
[report.md](../bench/results/kcp-fec-2026-12-19/report.md) and `raw/` there; kcp-go interop
passes all six crypt/FEC combinations in both directions and the drop-every-7th relay.

### HttpArena: work stealing vs event loops against six frameworks (2026-11-30)

akio `main` at `4eedcbd6`, one HttpArena entry built twice: `akio-steal`
(`AKIO_DEFAULT_SCHEDULING=work-stealing`, the default) and `akio-evloop` (`event-loops`); the
QUIC listener runs on event loops in both. References: HttpArena's `aegon`, `viltrum`, `ntex`,
`dusty`, `actix` and `fib` entries (standard, not `-tuned`). `lbench.sh` method on gpu51 (server
cpuset `0-3,8-11`, load generators on `4-7,12-15`, 8 threads), every profile each entry
subscribes to except the connections-1m/5m and database ones, best of 3 runs per round, 3 rounds
with the order rotated, each round alone under `quiet.sh run`. Scores come from HttpArena's own
`gen_leaderboard_data.py` with these eight entries as the whole field (not the public board's
numbers); CPU and peak memory are HttpArena's own `docker stats` sampling. Report, per-test
tables, raw logs and scripts: [bench/results/httparena-2026-11-30](../bench/results/httparena-2026-11-30/report.md)
(Chinese).

Composite per family (median of the rounds' scores; ranks in brackets; rounds within ±1%):

| Entry | H/1.1 (of 8000) | H/2 (6000) | H/3 (2000) | gRPC (2000) | WebSocket (3000) |
|---|---:|---:|---:|---:|---:|
| akio-evloop | 7279 (3) | **3843 (1)** | 1940 (4) | 1967 (2) | 2709 (4) |
| akio-steal | 6887 (4) | 3841 (2) | 1947 (3) | 1970 (3) | 2560 (5) |
| aegon | 7518 (2) | 3035 (3) | 1961 (2) | **2000 (1)** | **2992 (1)** |
| viltrum | **7587 (1)** | 2924 (4) | — | — | 2848 (2) |
| dusty | 6646 (5) | — | — | — | 2782 (3) |
| ntex | 5999 (6) | — | — | — | — |
| actix | 5666 (7) | 380 (6) | — | — | — |
| fib | 5095 (8) | 2410 (5) | **1994 (1)** | 1072 (4) | — |

- **Work stealing vs event loops**: H/1.1 −5.4% and WebSocket −5.5% in score, H/2, H/3 and gRPC
  equal. Throughput steal/evloop: baseline 0.952, limited-conn 0.947, echo-ws 512c 0.880
  (16384c 0.982), async 1.173; per-round ratios within ±1%. CPU per request at fixed rate:
  latency-10k ×1.225, 8gbit ×1.129. latency-1m: same CPU, mean latency 1.50 ms vs 240 µs and p99
  12.0 vs 3.55 ms; p99 is higher under work stealing almost everywhere.
- **Where akio leads**: H/2 and h2c (baseline-h2 6.69M vs viltrum 5.15M and aegon 4.79M; static-h2
  796k vs 534k), json-tls and static-tls, 8gbit CPU per request, H/3 at the same rate on 258% CPU
  (aegon 388%, fib 491%), H/2 memory at 4096 connections (169 MiB vs aegon 4.5 GiB).
- **Where it trails**: H/1.1 baseline 1.08M vs aegon 1.24M (−13%), pipelined 6.92M vs viltrum
  9.37M (−26%), echo-ws vs aegon −17 to −20%, async 603k vs viltrum 881k, json-comp vs aegon −9%,
  latency-1m p99 2.4× aegon's, idle memory 97 MiB vs viltrum 11 MiB.
- Follow-ups (no library change in this run): whether work stealing should stay the default for
  HTTP listeners; its readiness latency (`event_interval` 61, one driver) and idle wake-ups; the
  H/1.1 small-request and pipelining paths; io_uring sends for WebSocket; resident memory.

### Work stealing at light load (ADR-205, HttpArena same-run A/B, 2026-11-30)

Item 2 of the HttpArena run above. gpu51, one `quiet.sh` window, `scripts/benchmark.sh` with
`SKIP_TUNE=true` (host sysctls as configured), best of 3 per profile, 2 rounds with the order
alternated. Before: the run's `httparena-akio-steal` image (akio `4eedcbd6`, retagged
`akio-stealb`); after: the same entry built from ADR-205 (`akio-wsr`).

| Profile | Before (r1 / r2) | After (r1 / r2) |
|---|---|---|
| latency-10k: CPU per request | 11.60 / 11.59 µs | **10.00 / 9.98 µs** (−14%) |
| latency-10k: p99 | 55 / 51 µs | 55 / 53 µs |
| latency-1m: CPU per request | 7.60 / 7.66 µs | 7.65 / 7.73 µs |
| latency-1m: p99 | 25.5 / 16.3 ms | 32.6 / 14.6 ms |
| baseline 4096c | 1.018M / 1.033M | 1.026M / 1.029M |
| async 32000c | 703k / 709k | 706k / 707k |

- Per request at 10k (`perf stat`): `epoll_wait` 1.88 → 1.0 (event loops 1.0); futex 0.1 and
  context switches 1.0 before and after.
- latency-1m is saturated (about 7.9 of 8 server CPUs): means of one build swing from 1.7 to
  34 ms between runs, so its gap to event loops is not a scheduling result. Shorter
  `event_interval` (31/15/7/1), a cap on the events a poll takes and skipping polls while a
  worker's queue is long were measured and rejected (ADR-205).
- Balance under skewed load (`skew-bench`, 4 cases with a few heavy connections): throughput,
  p99, requests per connection and per-worker CPU (cv ≤ 0.002) unchanged (table in ADR-205).

### WebSocket echo on epoll (ADR-207, same-run A/B, 2026-11-30)

Measured on gpu51 with HttpArena's `benchmark.sh` (gcannon `--ws`, server on CPUs 0-3,8-11, load
generator on 4-7,12-15, `tune.sh` applied and the `/etc/sysctl.d` values restored after each
round), 3 rounds with the order of the two entries rotated, each under `quiet.sh`; each cell is
the median of the rounds' best-of-3 runs, messages/s. `main` is the `akio-steal` entry (akio
4eedcbd6, no runtime change since), `ADR-207` the same entry built from the branch; both work
stealing on epoll.

| Profile, connections | main | ADR-207 | ratio (median) | per round |
|---|---:|---:|---:|---:|
| echo-ws 512 | 1,069,223 | 1,124,816 | 1.052 | 1.038–1.071 |
| echo-ws 4096 | 1,143,325 | 1,193,971 | 1.044 | 1.042–1.046 |
| echo-ws 16384 | 958,876 | 1,015,920 | 1.059 | 1.059–1.087 |
| echo-ws-pipeline 512 | 15,738,310 | 16,402,144 | 1.042 | 1.015–1.052 |
| echo-ws-pipeline 4096 | 16,489,484 | 16,910,406 | 1.026 | 1.023–1.027 |
| echo-ws-pipeline 16384 | 14,040,133 | 14,537,150 | 1.035 | 1.033–1.044 |
| echo-ws-limited 512 | 791,139 | 794,629 | 1.004 | 1.004–1.019 |
| echo-ws-limited 4096 | 796,331 | 808,799 | 1.016 | 1.016–1.026 |

echo-ws (one ~5-byte message per read) gains 4–6%, echo-ws-pipeline (16 per read) 3–4%,
echo-ws-limited (a reconnect every 10 messages; held by the load generator) 0–2%. Before the
change, `perf` during echo-ws-pipeline 512c: one `recvfrom` and one `writev` per read in both
schedulings, 1853 instructions per message with work stealing against 1795 with event loops, and
work stealing busy on ~7.4 of 8 CPUs (45 k `futex` calls in 4 s against 100): the rest of the
gap to event loops is worker parking, not the WebSocket path.

`perf stat` on the server's CPUs (4 s, 512 connections, the same two images, `main` / ADR-207):
echo-ws-pipeline 15.78 M / 16.50 M messages/s, one `writev` per read becomes one `sendto`,
2359 / 2260 cycles and 1855 / 1814 instructions per message; echo-ws 1.09 M / 1.11 M, 34.3 k /
32.6 k cycles and 22.7 k / 21.7 k instructions per message. The branch measured here also did the
unmask tail in one word, which a microbenchmark then showed slower than the byte loop for 3–7
bytes (4.6–7.0 ns against 1.6–2.4 ns: two `memcpy` calls); it was taken out before landing.

### Loop timers: the timer wheel's slots as intrusive lists (ADR-208, same-run A/B, 2026-11-30)

Item 6 of the 2026-11-30 HttpArena run (`async`: `GET /delay/10`, each request answered from a
`Context::after` loop timer, 32,000 connections). gpu51, HttpArena's own `benchmark.sh` with the
settings of that run (server cpuset `0-3,8-11`, load generators on `4-7,12-15`, 8 threads, best of
3 runs of 5 s), `akio-steal` (4eedcbd6, work stealing) against `akio-wsasync` (the same entry built
from this change, work stealing), 3 rounds with the order alternating, each round its own
`quiet.sh` window.

| Profile | Metric | akio-steal r1 / r2 / r3 | akio-wsasync r1 / r2 / r3 | Per-round ratio (median) |
|---|---|---:|---:|---:|
| async (32000c) | req/s | 702,202 / 694,477 / 687,639 | 705,932 / 695,457 / 689,512 | 1.005 / 1.001 / 1.003 (**1.003**) |
| baseline (4096c) | req/s | 1,011,668 / 1,008,602 / 1,003,747 | 1,021,656 / 1,006,782 / 1,001,183 | 1.010 / 0.998 / 0.997 (**0.998**) |
| latency-10k (1024c) | CPU µs per request | 12.74 / 11.78 / 11.76 | 12.06 / 11.76 / 11.98 | 0.947 / 0.998 / 1.019 (**0.998**) |
| latency-10k | p99 µs | 59 / 56 / 56 | 58 / 56 / 57 | |

No measurable change end to end: the profile showed why (ADR-208): under work stealing every
worker runs at 100% in `async`, the timer code is under 0.5% of the server's CPU and the kernel's
TCP work 79%.

The wheel alone (`cargo run --release -p akio-timer --example wheel-bench`, pinned to one CPU,
median of 5 passes, rounds 2 and 3 of the same windows; ns per operation):

| Pattern | Old wheel r2 / r3 | New wheel r2 / r3 |
|---|---:|---:|
| `request`: arm 10 ticks out + fire, ~4,000 pending | 4.2 / 4.0 | 4.9 / 4.6 |
| `reset`: cancel + re-arm a 60 s timer, 32,000 pending | 19.5 / 19.2 | 13.2 / 13.1 |
| `next`: `next_deadline` with the `request` load | 1.1 / 1.1 | 0.8 / 0.8 |

Per-request deadlines (3,200 a tick, 30 s out, each cancelled 5 ticks later, 16,000 live; a
second window, 3 runs alternating old / new): 16.2 / 16.5 / 16.4 ns per deadline against
6.7 / 6.7 / 6.7, and the resident set grew by 586,560 KiB with the old wheel against 4 KiB.

Arm-and-fire costs 0.6 ns more (the list links are written on schedule and release); cancelling
is 32% cheaper and frees the entry at once, where the old wheel kept a cancelled timer's entry
until its slot came up: with deadlines cancelled long before they are due, the old wheel's memory
grew with the rate times the deadline.

### Resident memory (ADR-210, HttpArena same-run A/B, 2026-11-30)

Item 7 of the HttpArena run above. gpu51, `scripts/benchmark.sh` with the run's sysctls (`tune.sh`,
restored afterwards), best of 3 per profile, 3 rounds with six variants rotated, each round alone
under `quiet.sh run`. All are akio `4eedcbd6` on work stealing. Memory is HttpArena's `docker stats`
peak; each cell is the median over the rounds. "THP off" is `MIMALLOC_ALLOW_THP=0` in the image;
"shared" is the TCP listeners sharing one group (`io_threads`, no `.threads(n)` per listener);
"lazy" is ADR-210's read buffer allocated at a worker's first read.

| Profile | as run | THP off | shared | THP off + shared | lazy | all three |
|---|---:|---:|---:|---:|---:|---:|
| latency-10k 1024c | 87 MiB | 17 MiB | 71 MiB | 14 MiB | 75 MiB | **14 MiB** |
| baseline 4096c | 130 MiB / 1.032M | 50 / 0.996× | 111 / 0.996× | 47 / 0.992× | 115 / 0.995× | **47 / 0.991×** |
| json-comp 4096c | 155 MiB / 223.0k | 54 / 0.998× | 134 / 0.994× | 53 / 0.996× | 143 / 1.015× | **52 / 0.989×** |
| json-comp 16384c | 278 MiB / 214.5k | 148 / 1.004× | 289 / 1.004× | 160 / 1.004× | 272 / 1.020× | **163 / 1.011×** |
| json-tls 4096c | 186 MiB / 429.8k | 99 / 1.029× | 168 / 1.025× | 95 / 1.035× | 184 / 1.027× | **99 / 1.023×** |
| async 32000c | 418 MiB / 706.2k | 308 / 0.998× | 414 / 1.005× | 298 / 0.987× | 417 / 0.989× | **306 / 0.987×** |

Throughput is within each variant's spread over the rounds (baseline "as run" 1.027M to 1.034M).
Threads: 42 as run, 18 shared. At idle, 76 of the 77 MiB of anonymous memory were mimalloc's
transparent huge pages. At baseline 4096c with all three, it was about 12 MiB of heap and 15 MiB
of socket buffers. Data and scripts:
[bench/results/httparena-ws-memory-2026-11-30](../bench/results/httparena-ws-memory-2026-11-30).

### HTTP/1.1 pipelining: answers per read (ADR-211, same-run A/B, 2026-11-30)

Item 4 of the 2026-11-30 HttpArena run (`pipelined`: gcannon, 16 requests per write, `GET
/pipeline` answered `ok`; viltrum led at 9.37M against akio's 6.69M). gpu51, HttpArena's own
`benchmark.sh` with the settings of that run (server cpuset `0-3,8-11`, load generators on
`4-7,12-15`, 8 threads, `tune.sh` applied and the `/etc/sysctl.d` values restored after each
window), best of 3 runs per round, 3 rounds with the order alternating, each window under
`quiet.sh`, work stealing on epoll. `main` is the `akio-steal` entry built from `main` at
`6c62a356`, `ADR-211` the same entry built from the change on top of it; req/s.

| Profile, 4096 connections | main | ADR-211 | ratio (median) | per round |
|---|---:|---:|---:|---:|
| pipelined | 6,776,051 | 7,144,921 | **1.054** | 1.049–1.058 |
| baseline | 1,065,187 | 1,059,550 | 0.995 | 0.987–1.004 |

`baseline` (one request per read) never reaches the code that moves a tail, so it runs the same
path as an earlier version of the change, which measured 0.998–1.006 against the 4eedcbd6 entry
in its own 3 rounds; the six rounds together put `baseline` at 0.999 (noise is about ±1%). That
earlier version (the tail not moved: two chunks per 16 answers, `writev`) measured `pipelined`
1.036–1.040; a first one that copied a lone answer too measured `pipelined` 1.040 and `baseline`
0.995 in 3 of 3 rounds, which the change avoids.

Before the change (4eedcbd6 entry, `perf stat` over 5 s at 6.5M req/s, 4096 connections): 2,014,976
`recvfrom` and 2,014,974 `writev` (16 iovecs each), 16.6 k `epoll_wait`, 1.7 k `futex`: one read
and one write per 16 requests already. A counting global allocator: 0 allocations per pipelined
request under either scheduling (`crates/akio-http/tests/pipelined_allocs.rs`). Profile: kernel
55.5% of the server's cycles, akio 40.7%; `clock_gettime` for `Date` about 2.5%. viltrum in the
same setup: 9.24M req/s, one `recvfrom` and one `sendto` per 16 requests, kernel 69.6% and user
27.1%. Per request the kernel's share is about the same; akio's user cycles are about 2.1× viltrum's,
so the rest of the gap is the HTTP/1.1 parse, dispatch and encode path, not batching or allocation.

Event loops (2026-12-01, same method): `main` is the `akio-evloop` entry
(`AKIO_DEFAULT_SCHEDULING=event-loops`, epoll) built from `ab1ab533`, the last commit before the
change; `ADR-211` is the same entry built from `76cb736f`, the change. 3 rounds, order alternating, best of 3 per round; req/s.

| Profile, 4096 connections, event loops | main | ADR-211 | ratio (median) | per round |
|---|---:|---:|---:|---:|
| pipelined | 6,816,284 | 7,355,484 | **1.075** | 1.073–1.082 |
| baseline | 1,107,377 | 1,104,677 | 0.998 | 0.989–1.007 |

Event loops gain more than work stealing (1.075× against 1.054×). `pipelined` was faster in all 3
rounds. `baseline` was faster in one round and slower in two, within noise.

### HttpArena rerun after the work-stealing batch (ADR-205 to 211, 2026-12-01)

The 2026-11-30 run repeated on `main` at `bcb4ce21`. The method, the eight entries and the scorer
are the same: 3 rounds, each alone under `quiet.sh run`, with 10 minutes between rounds. The
entry also changed, so part of every delta comes from the entry, not the library:
- the four TCP listeners share one group of I/O threads (`io_threads`, ADR-210). Before, each
  listener had 8 threads, so event loops ran 32 loops.
- the image sets `MIMALLOC_ALLOW_THP=0`.

Report, delta table and raw data:
[bench/results/httparena-2026-12-01](../bench/results/httparena-2026-12-01/report.md) (Chinese).

| Entry | H/1.1 | H/2 | H/3 | gRPC | WebSocket | Sum |
|---|---:|---:|---:|---:|---:|---:|
| akio-evloop | **7496 (1), +3.0%** | **3879 (1), +0.9%** | 1949 (3) | 1977 (2) | 2798 (3), +3.3% | 18099, +2.0% |
| akio-steal | 7161 (4), +4.0% | 3861 (2), +0.5% | 1940 (4) | 1975 (3) | 2628 (5), +2.6% | 17565, +2.1% |
| aegon | 7350 (3) | 3031 (3) | 1965 (2) | **1998 (1)** | **2993 (1)** | 17338 |
| viltrum | 7495 (2) | 2931 (4) | — | — | 2849 (2) | 13275 |

The other entries moved by 0 to −2%, which is the effect of a higher best in the field. On the
same tests they ran within ±1.2% of 11-30.

- **Gains, both schedulings**:
  - json-comp: +22 to +25% (ADR-206), now ahead of aegon.
  - pipelined: +6 to +7% (ADR-211).
  - echo-ws: +2.4 to +4.8% (ADR-207).
  - baseline: +2.8%.
  - H/2, H/3 and gRPC: within ±1%.
- **Work stealing at fixed rate**:
  - latency-10k CPU per request: 11.69 µs becomes 9.40 µs (ADR-205), equal to event loops' 9.31 µs.
  - latency-1m mean latency is unchanged: 1.57 ms, against 186 µs under event loops.
- **async: flat.** ADR-208 made the timer wheel faster, but its share of an HttpArena request was
  already noise.
- **Peak memory**: baseline 4096c went from 130 to 47 MiB, latency-10k from 91 to 14 MiB, and echo-ws
  512c from 87 to 12 MiB. Most of this is THP off.
- **Still open, work stealing vs event loops**:
  - Composite: H/1.1 −4.5% and WebSocket −6.1%.
  - Throughput: echo-ws 512c 0.866, baseline 0.954, async 1.155.
  - p99 is higher under work stealing on most tests.
- **Event loops against the best in the field, the second batch**:
  - async: 0.68 of viltrum. Timers fire once per poll batch (ADR-208).
  - json-h2c: 0.86 of aegon.
  - echo-ws: 0.87 of aegon.
  - baseline: 0.90 of aegon.
  - pipelined: 0.79 of viltrum (not scored).
### HTTP/1.1 user-space path (ADR-215, same-run A/B, 2026-12-01)

The follow-up of ADR-211: after it, akio and viltrum made the same system calls with the same kernel
cost per request, and the gap was akio's user cycles. Same setup as the ADR-211 A/B above (gpu51,
HttpArena's `benchmark.sh`, best of 3 runs per round, 3 rounds in alternating order, each window
under `quiet.sh`, epoll). `main` is the entry built from `main` at `5870998b`, `ADR-215` the same
entry built from the change on top of it, under each scheduling; req/s.

| Scheduling, profile (4096 connections) | main | ADR-215 | ratio (median) | per round |
|---|---:|---:|---:|---:|
| work stealing, pipelined | 7,172,009 | 7,475,984 | **1.043** | 1.042–1.045 |
| work stealing, baseline | 1,052,262 | 1,062,059 | 1.010 | 0.997–1.012 |
| event loops, pipelined | 7,391,030 | 7,769,910 | **1.051** | 1.050–1.058 |
| event loops, baseline | 1,105,742 | 1,113,857 | 1.012 | 0.999–1.012 |

Profiles in the same window (work stealing, `pipelined`, 10 s plain run, then `perf stat` and
`perf record` under load): `main` 7.12M req/s, 2,182,876 `recvfrom` and 2,182,870 `sendto` in 5 s;
ADR-215 7.42M req/s, 2,278,575 and 2,278,564. Still one read and one write per 16 requests. akio's own
code went from 42.5% to 40.4% of the server's cycles, about 9% fewer user cycles per request; kernel
time per request is unchanged. Top user symbols after the change: `Session::process` 4.5%,
`Response::encode` 4.3%, `Session::dispatch` 3.2%, `parse_request_text` 2.0%, `parse::head` 2.0%,
`Router::call` 1.7%, `fields` 1.7%, `Router::find` 1.6%. `from_utf8` fell to 0.6%.

The local loop `crates/akio-http/tests/h1_user_path.rs` (the whole HTTP/1.1 session on a connection
with no kernel socket, 16 pipelined requests per read, Apple M-series): 257 → 218 ns per request in
alternating runs of the two builds. Each step's share of that: one UTF-8 check per head about 5%,
encoding and `path` about 8%, the `h2c` check only with `Upgrade` included; inline response
positions about 2%.

### Loop timers within poll batches (ADR-216, same-run A/B, 2026-12-01)

The first item of the EventLoops batch in the 2026-12-01 HttpArena report: under `async` (each request
waits on a 10 ms `Context::after` timer), event loops fired due timers once per poll batch of 1,000 to
2,000 connections, about every 14 ms (ADR-208). ADR-216 fires them every 64 events within the batch.
Setup: gpu51, HttpArena's `benchmark.sh`, best of 3 runs per profile, 3 rounds in rotated order, all
in one `quiet.sh` window, epoll. `main` is the entry built from `bcb4ce21` (the 12-01 report's build),
`ADR-216` the same entry built from the change on `664acce6` (which adds only WebDAV and docs on top);
both schedulings; req/s.

| Scheduling, profile (connections) | main | ADR-216 | ratio (median) | per round |
|---|---:|---:|---:|---:|
| event loops, async (32,000) | 598,146 | 645,591 | **1.079** | 1.079–1.081 |
| work stealing, async (32,000) | 696,877 | 695,439 | 0.998 | 0.978–1.004 |
| event loops, baseline (4,096) | 1,101,573 | 1,104,185 | 1.002 | 0.995–1.007 |
| work stealing, baseline (4,096) | 1,049,152 | 1,058,255 | 1.009 | 1.007–1.009 |
| event loops, limited-conn (4,096) | 872,436 | 870,712 | 0.998 | 0.997–1.002 |
| work stealing, limited-conn (4,096) | 830,969 | 831,018 | 1.000 | 0.971–1.001 |
| event loops, pipelined (4,096) | 7,395,369 | 7,342,336 | 0.993 | 0.992–0.996 |
| work stealing, pipelined (4,096) | 7,167,798 | 7,286,492 | 1.017 | 1.003–1.020 |
| event loops, echo-ws (512 / 4,096 / 16,384) | 1,304,859 / 1,278,724 / 1,055,800 | 1,298,049 / 1,277,237 / 1,050,872 | 0.995 / 0.999 / 0.995 | 0.987–1.001 |
| work stealing, echo-ws (512 / 4,096 / 16,384) | 1,144,514 / 1,217,063 / 1,028,528 | 1,134,805 / 1,217,156 / 1,026,504 | 0.992 / 1.000 / 0.998 | 0.960–1.004 |
| event loops, json-comp (4,096 / 16,384) | 281,456 / 271,250 | 275,900 / 266,159 | 0.980 / 0.981 | 0.970–0.981 |
| work stealing, json-comp (4,096 / 16,384) | 276,505 / 266,490 | 269,223 / 261,652 | 0.974 / 0.982 | 0.970–0.984 |
| event loops, latency-10k / latency-1m (1,024) | 9,979 / 996,658 | 9,975 / 997,274 | 1.000 / 1.001 | 1.000–1.001 |

`async`'s p99 under event loops: 57.7 → 56.7 ms. Work stealing does not run the changed code (its
workers already fire timers between jobs), so its column measures what the rebuild alone moves:
`json-comp` fell by about 2% in both schedulings, so that drop belongs to the two rebuilt images, not
to the timer check. `latency-10k`'s CPU per request: 9.45 → 9.33 µs (event loops), 9.48 → 9.36 µs (work
stealing).

**io_uring addendum (same day).** The io_uring event loop took the same change (ADR-216, addendum):
after every 64 completions of a batch it fires due timers and submits what they sent. A second
same-run A/B, set up as above (3 rounds, one `quiet.sh` window), event loops only, all entries built
from `main` at `1bcbcc42`: `ep` epoll, `cap` epoll with the poll batch cut from 1,024 to 256 events,
`u0` io_uring (`AKIO_BACKEND=uring`), `u1` io_uring with the change. Medians of req/s; per-round
ranges in brackets.

| Profile (connections) | ep | cap | u0 | u1 | u1 / u0 | cap / ep | u1 / ep |
|---|---:|---:|---:|---:|---:|---:|---:|
| async (32,000) | 648,895 | 651,002 | 779,797 | 797,540 | **1.023** (1.012–1.023) | 1.003 (1.002–1.005) | 1.229 |
| baseline (4,096) | 1,116,652 | 1,114,859 | 1,268,912 | 1,265,612 | 0.997 (0.991–1.001) | 0.998 (0.992–1.004) | 1.133 |
| pipelined (4,096) | 7,760,025 | 7,716,976 | 8,279,862 | 8,274,192 | 0.999 (0.999–1.007) | 0.994 (0.986–1.000) | 1.066 |
| echo-ws (512) | 1,301,510 | 1,300,990 | 1,465,138 | 1,460,983 | 0.997 (0.990–0.999) | 1.000 (0.996–1.004) | 1.123 |
| echo-ws (4,096) | 1,279,100 | 1,282,806 | 1,426,768 | 1,427,327 | 1.000 (0.998–1.003) | 1.003 (1.002–1.004) | 1.116 |
| echo-ws (16,384) | 1,058,332 | 1,054,524 | 1,114,938 | 1,119,473 | 1.004 (1.000–1.012) | 0.996 (0.974–1.005) | 1.058 |
| json-comp (4,096) | 277,857 | 278,951 | 291,181 | 294,755 | 1.012 (1.010–1.014) | 1.004 (0.993–1.010) | 1.061 |
| json-comp (16,384) | 266,267 | 271,117 | 277,106 | 280,581 | 1.013 (1.000–1.024) | 1.018 (1.012–1.025) | 1.054 |

`async`'s p99: 56.0 ms (`ep`), 55.6 (`cap`), 54.1 (`u0`), 55.4 (`u1`). The batch cap gains nothing
once timers fire within the batch. The io_uring backend is ahead of epoll on every profile here,
and `baseline`'s p99 halves (7.1 → 3.7–4.4 ms). Segments per request on `async`, measured afterwards with `nstat` over 5 s: 3.09 (`ep`) against
2.77 (`u1`); on `baseline` 2.07 (`ep`), 2.12 (`u1`) and 2.03 (aegon).

### WebSocket echo under event loops (ADR-217, same-run A/B, 2026-12-01)

EventLoops follow-up 3 of the 2026-12-01 run ([report](../bench/results/httparena-2026-12-01/report.md),
§4): the event-loop entry (epoll) echoed 1.31M WebSocket messages/s at 512 connections against
aegon's 1.50M. Same setup as the A/Bs above (gpu51, HttpArena's `benchmark.sh`, best of 3 runs per
round, each window under `quiet.sh`), 3 rounds with the entries in rotating order. Three event-loop
entries from `main` at `478f3d34`: `main epoll` (the entry as published), `main uring` (the same
with `AKIO_BACKEND=uring`), and `ADR-217` (the change on top of `main`, on io_uring); req/s, ratios
are the median of the per-round ratios (range in brackets).

| Profile | main epoll | main uring | ADR-217 | ADR-217 / main uring | ADR-217 / main epoll |
|---|---:|---:|---:|---:|---:|
| baseline, 4096c | 1,113,243 | 1,262,253 | 1,261,915 | 0.999 (0.990–1.006) | 1.134 (1.122–1.140) |
| pipelined, 4096c | 7,788,073 | 8,212,057 | 8,259,232 | 1.007 (0.994–1.012) | 1.060 (1.048–1.069) |
| async, 32000c | 599,603 | 811,396 | 809,739 | 1.008 (0.998–1.040) | 1.350 (1.308–1.369) |
| json-comp, 4096c | 280,639 | 295,153 | 292,974 | 0.994 (0.993–1.002) | 1.044 (1.044–1.055) |
| json-comp, 16384c | 267,772 | 281,369 | 278,765 | 0.992 (0.990–0.998) | 1.041 (1.027–1.054) |
| json-tls, 4096c | 443,305 | 438,752 | 438,514 | 1.002 (0.997–1.007) | 0.991 (0.987–1.005) |
| 8gbit, 512c | 49,483 | 49,517 | 49,462 | 0.999 (0.999–0.999) | 1.000 (0.996–1.002) |
| static-tls, 1024c | 332,432 | 329,986 | 329,567 | 1.000 (0.993–1.002) | 0.991 (0.990–0.997) |
| static-h2, 256c | 784,418 | 630,856 | 770,291 | 1.221 (1.203–1.279) | 0.983 (0.982–1.009) |
| static-h2, 1024c | 768,850 | 599,336 | 762,393 | 1.272 (1.242–1.325) | 0.987 (0.976–0.992) |
| baseline-h2, 256c | 6,707,123 | 6,666,811 | 6,676,984 | 1.003 (1.002–1.004) | 0.996 (0.993–1.004) |
| baseline-h2, 1024c | 6,460,669 | 6,417,328 | 6,426,929 | 1.000 (0.998–1.003) | 0.994 (0.993–0.996) |
| echo-ws, 512c | 1,305,273 | 1,459,140 | 1,458,940 | 1.000 (0.997–1.001) | 1.118 (1.115–1.121) |
| echo-ws, 4096c | 1,278,669 | 1,423,610 | 1,419,376 | 0.997 (0.996–1.001) | 1.110 (1.104–1.115) |
| echo-ws, 16384c | 1,055,932 | 1,122,058 | 1,121,289 | 0.999 (0.996–1.007) | 1.062 (1.060–1.066) |
| echo-ws-pipeline, 512c | 18,884,185 | 21,033,132 | 21,071,353 | 1.002 (0.994–1.003) | 1.115 (1.111–1.118) |
| echo-ws-pipeline, 4096c | 18,284,499 | 20,148,723 | 20,059,257 | 0.996 (0.996–1.000) | 1.097 (1.094–1.104) |
| echo-ws-pipeline, 16384c | 15,299,581 | 16,184,504 | 16,247,763 | 1.004 (0.996–1.010) | 1.063 (1.062–1.063) |
| echo-ws-limited, 512c | 859,951 | 858,821 | 858,215 | 0.999 (0.999–1.000) | 0.997 (0.996–1.000) |
| echo-ws-limited, 4096c | 836,216 | 830,925 | 829,748 | 0.999 (0.989–1.001) | 0.993 (0.990–0.993) |

`static-h2` on io_uring before the change: the same cycles as epoll at 640k req/s against 790k
(256 connections), with `_copy_from_iter` at 9.9% of the cycles against 4.5% and 470 MB RSS against
160 MB. With `AKIO_URING_SENDS=write` (no ring sends): 752k req/s, `_copy_from_iter` 4.4%, but
`echo-ws` 1.38M instead of 1.46M. The 64 KiB threshold keeps both. The WebSocket profile behind the
change (512 connections, one message per round trip, 4 s of `perf stat`): epoll 4.94M `recvfrom` and
4.94M `sendto` for 1.30M msg/s; io_uring 179k `io_uring_enter` for 1.46M; aegon 151k for 1.50M. The
kernel takes 94–96% of the cycles on all three.

Work stealing never uses ring sends, so the change does not apply there. Same window, work-stealing
entries from `main` and with the change (epoll), 3 rounds in alternating order:

| Profile | main | ADR-217 | ratio (median, range) |
|---|---:|---:|---:|
| baseline, 4096c | 1,061,114 | 1,064,273 | 1.001 (0.989–1.005) |
| static-h2, 256c | 789,879 | 780,616 | 1.002 (0.978–1.006) |
| static-h2, 1024c | 758,462 | 773,763 | 1.028 (1.014–1.029) |
| echo-ws, 512c | 1,130,683 | 1,133,166 | 1.002 (0.997–1.007) |
| echo-ws, 4096c | 1,218,964 | 1,216,550 | 0.999 (0.995–0.999) |
| echo-ws, 16384c | 1,025,723 | 1,028,968 | 1.008 (0.995–1.010) |
| echo-ws-pipeline, 512c | 16,430,000 | 16,605,827 | 1.006 (0.997–1.025) |
| echo-ws-pipeline, 4096c | 17,490,998 | 17,483,808 | 0.999 (0.997–1.005) |
| echo-ws-pipeline, 16384c | 15,000,547 | 14,952,577 | 0.999 (0.994–1.003) |

The `static-h2` 1024c row is noise: the code path is the same for these connections, and
`static-h2` varies by ±3% between rounds.

### Accept path (ADR-219, same-run A/B, 2026-12-01)

EventLoops follow-up 2 of the 2026-12-01 run (the HTTP/1.1 small-request path). Listening sockets get
`TCP_NODELAY`, which accepted connections inherit, and connections come non-blocking from `accept4`
(or the multishot accept SQE): two system calls fewer per accepted TCP connection. The epoll event
loop also allocates its read buffer on first read. Same setup as the A/Bs above (gpu51, best of 3
runs per round, one `quiet.sh` window), 3 rounds in rotated order. `main` is `2d769862`; both sides
were built fresh in three modes. req/s; ratios are the median of the per-round ratios.

| Scheduling, backend | Profile (4096c) | main | ADR-219 | ratio (median, range) |
|---|---|---:|---:|---:|
| event loops, epoll | baseline | 1,115,719 | 1,117,615 | 0.999 (0.996–1.002) |
| event loops, epoll | limited-conn | 886,738 | 890,236 | 1.002 (1.000–1.004) |
| event loops, epoll | pipelined | 7,683,369 | 7,789,155 | 1.014 (1.011–1.015) |
| event loops, io_uring | baseline | 1,266,424 | 1,267,360 | 1.001 (0.998–1.001) |
| event loops, io_uring | limited-conn | 879,341 | 878,481 | 1.003 (0.999–1.009) |
| event loops, io_uring | pipelined | 8,302,537 | 8,250,121 | 0.995 (0.981–0.998) |
| work stealing | baseline | 1,071,531 | 1,068,336 | 0.997 (0.995–0.997) |
| work stealing | limited-conn | 841,853 | 852,064 | 1.012 (1.009–1.014) |
| work stealing | pipelined | 7,533,494 | 7,516,278 | 1.002 (0.994–1.006) |

Only `limited-conn` reconnects (every 10 requests), so only it can show the change: work stealing
1.012×, event loops within 0.5%. `baseline` and `pipelined` accept each connection once; their
spread (0.995–1.014×) is between the two builds. Container memory under load moved by at most
2 MiB in every mode.

### Event loops default to io_uring (ADR-220, 2026-12-01)

Superseded by ADR-224 (2026-12-02): epoll stays the default. The numbers below are what an application gains by choosing `.backend(Backend::IoUring(..))` for event loops.

No new run: the default rests on two same-run A/Bs in this file ("Loop timers within poll batches" and "WebSocket echo under event loops"), which compared one event-loop build
on both backends (gpu51, HttpArena `benchmark.sh`, 3 rounds in rotated order, one `quiet.sh`
window each).

| Profile | io_uring / epoll, ADR-216 addendum (`u1` / `ep`) | io_uring / epoll, ADR-217 (`rd` / `main` epoll) |
|---|---:|---:|
| async (32,000) | 1.229 | 1.350 |
| baseline (4,096) | 1.133 | 1.134 |
| pipelined (4,096) | 1.066 | 1.060 |
| echo-ws (512 / 4,096 / 16,384) | 1.123 / 1.116 / 1.058 | 1.118 / 1.110 / 1.062 |
| json-comp (4,096 / 16,384) | 1.061 / 1.054 | 1.04 |
| static-h2, json-tls, static-tls, baseline-h2 | — | 0.98–0.99 |
| echo-ws-limited | — | 0.99–1.00 |

The TLS and HTTP/2 cases sit at the edge of the run-to-run noise (±1%); the others are 4–35%
ahead. Applications that want epoll keep it with `.backend(Backend::Epoll)` or
`AKIO_DEFAULT_BACKEND=epoll`.

### JSON writer (ADR-221, same-run A/B, 2026-12-01)

EventLoops follow-up 4 of the 2026-12-01 run. The HttpArena entry writes its `/json/{count}` responses
with `akio_http::json` (field names prepared at compile time, strings checked 8 bytes at a time,
integers four digits at a time) in place of `#[derive(Serialize)]` and `serde_json::to_vec`; the bytes
on the wire are the same (every `json` URI compared, plain, `h2c` and gzip). Same setup as the A/Bs
above (gpu51, best of 3 runs per round, one `quiet.sh` window), 3 rounds in rotated order. `main` is
`63e80bac`. req/s; ratios are the median of the per-round ratios; CPU and p99 are medians.

| Scheduling | Profile (connections) | main | ADR-221 | ratio (median, range) | CPU % | p99 ms |
|---|---|---:|---:|---:|---:|---:|
| event loops, io_uring | json-h2c (1,024) | 1,161,226 | 1,980,017 | 1.702 (1.676–1.714) | 769 → 778 | 32.9 → 18.3 |
| event loops, io_uring | json-h2c (4,096) | 1,153,027 | 1,925,435 | 1.675 (1.666–1.708) | 766 → 774 | 133.4 → 81.8 |
| event loops, io_uring | json-comp (4,096) | 294,823 | 356,860 | 1.210 (1.206–1.225) | 802 → 846 | 17.1 → 14.5 |
| event loops, io_uring | json-comp (16,384) | 280,172 | 335,405 | 1.197 (1.185–1.202) | 859 → 856 | 79.8 → 62.0 |
| event loops, io_uring | json-tls (4,096) | 436,096 | 437,302 | 1.002 (1.002–1.008) | 589 → 495 | — |
| work stealing | json-h2c (1,024) | 1,177,121 | 1,970,400 | 1.682 (1.664–1.685) | 809 → 775 | 85.9 → 54.3 |
| work stealing | json-h2c (4,096) | 1,156,656 | 1,931,276 | 1.673 (1.666–1.693) | 811 → 770 | 425.5 → 239.9 |
| work stealing | json-comp (4,096) | 278,217 | 331,112 | 1.195 (1.189–1.206) | 808 → 857 | 57.9 → 47.5 |
| work stealing | json-comp (16,384) | 267,864 | 317,169 | 1.187 (1.182–1.187) | 871 → 807 | 350.9 → 369.7 |
| work stealing | json-tls (4,096) | 435,721 | 441,976 | 1.012 (1.007–1.017) | 694 → 658 | — |

Microbenchmark of the same responses (the seven `json-h2c` requests, 1 to 50 items, mean per request,
one thread): `serde_json` 4.83 µs, `sonic-rs` about 4.5 µs, `akio_http::json` 1.98 µs, a writer
hand-written for this response 1.85 µs.

`json-h2c` was 0.861 of aegon's 1.37M in the 2026-12-01 run, with JSON 61% of akio's server samples; it
is now about 1.98M. `json-comp` gains less because gzip is most of what is left. `json-tls` is capped by
the load generator at about 437k; at that rate the server uses 5–16% less CPU. Container memory under
load moved by at most 15 MiB, in both directions.

### Encoding into the send queue (ADR-223, same-run A/B, 2026-12-01)

`HttpConfig::encode_into_send_queue` off (`off`) against on (`on`): the same HttpArena entry built
twice from the ADR-223 branch (on `63e80bac`), differing only in that one line. Same setup as the
ADR-215 A/B above (gpu51, HttpArena's `benchmark.sh`, best of 3 runs per round, 3 rounds in
alternating order, one `quiet.sh` window). The event-loop entry pins epoll; the io_uring pair is the
same entry with `AKIO_BACKEND=uring`. req/s; ratios are the median of the per-round ratios.

| Scheduling, profile (4096 connections) | off | on | ratio (median) | per round |
|---|---:|---:|---:|---:|
| work stealing, pipelined | 7,323,456 | 7,555,804 | **1.030** | 1.029–1.037 |
| work stealing, baseline | 1,047,073 | 1,047,660 | 1.002 | 0.994–1.002 |
| event loops (epoll), pipelined | 7,521,878 | 7,794,425 | **1.033** | 1.031–1.039 |
| event loops (epoll), baseline | 1,095,532 | 1,094,958 | 0.991 | 0.987–1.006 |
| event loops (io_uring), pipelined | 8,046,099 | 8,262,742 | **1.027** | 1.018–1.029 |
| event loops (io_uring), baseline | 1,240,042 | 1,249,917 | 1.009 | 1.008–1.018 |

`pipelined` (16 requests per read) gains about 3% under every scheduling and backend, including
io_uring, where the tail grows only while no send is in flight. `baseline` (one request per read, so
one response per tail) is unchanged within noise. The local loop `crates/akio-http/tests/h1_user_path.rs`
(Apple M-series, alternating runs): about 224 → 215 ns per request.

### WebDAV against Go's `golang.org/x/net/webdav` (`tools/bench/webdav.sh`, 2026-12-02)

Setup: gpu51, both servers on one local directory on ext4 (NVMe): akio-webdav's `webdav-serve`
example (`LocalFs`, in-memory locks, work stealing) against `tools/bench-ref/webdav-go/server`
(`webdav.Dir`, `webdav.NewMemLS`, Go 1.27, x/net v0.57.0), servers on CPUs 0–3,8–11, the load
(`tools/bench-ref/webdav-go/load`, one keep-alive connection per client) on 4–7,12–15. Three
rounds through `quiet.sh` with the server order rotated, 8 s per cell after a 2 s warm-up (15 s for
100 MiB); medians of the three, no errors in any cell. CPU is the server's user + system time per
request over the measured window. `copy` and `move` use 4 KiB files; `lock` counts `LOCK` and
`UNLOCK` as one request each; `propfind` is `Depth: 1` with no body (allprop) on 1,000 files.

| Operation | Clients | akio req/s | Go req/s | akio/Go | akio p50 / p99 ms | Go p50 / p99 ms | CPU µs/req akio / Go |
|---|---:|---:|---:|---:|---|---|---|
| `GET` 4 KiB | 1 | 19,752 | 18,600 | 1.06 | 0.050 / 0.063 | 0.052 / 0.081 | 41 / 56 |
| | 16 | 168,953 | 159,450 | 1.06 | 0.073 / 0.392 | 0.086 / 0.344 | 43 / 46 |
| | 128 | 234,285 | 171,051 | 1.37 | 0.447 / 2.135 | 0.521 / 3.428 | 34 / 46 |
| `GET` 1 MiB | 1 | 3,941 (4,132 MB/s) | 3,541 (3,713 MB/s) | 1.11 | 0.248 / 0.311 | 0.268 / 0.400 | 169 / 207 |
| | 16 | 25,225 (26,451 MB/s) | 23,879 (25,039 MB/s) | 1.06 | 0.603 / 1.497 | 0.621 / 1.549 | 114 / 137 |
| | 128 | 24,168 (25,342 MB/s) | 22,904 (24,016 MB/s) | 1.06 | 3.31 / 29.1 | 3.60 / 28.5 | 102 / 123 |
| `GET` 100 MiB | 1 | 3,586 MB/s | 3,467 MB/s | 1.03 | 28.5 / 34.4 | 30.2 / 33.5 | 5,231 / 6,290 |
| | 16 | 21,978 MB/s | 21,789 MB/s | 1.01 | 75 / 114 | 76 / 115 | 4,849 / 5,355 |
| | 128 | 22,013 MB/s | 21,873 MB/s | 1.00 | 592 / 1,027 | 598 / 1,034 | 4,860 / 5,410 |
| `PUT` 4 KiB | 1 | 8,465 | 10,308 | 0.82 | 0.116 / 0.142 | 0.093 / 0.136 | 100 / 102 |
| | 16 | 30,930 | 68,741 | 0.45 | 0.476 / 1.169 | 0.191 / 0.670 | 179 / 91 |
| | 128 | 22,888 | 71,074 | 0.32 | 5.48 / 8.41 | 1.26 / 7.74 | 128 / 91 |
| `PUT` 1 MiB | 1 | 1,643 (1,723 MB/s) | 1,266 (1,327 MB/s) | 1.30 | 0.533 / 0.617 | 0.774 / 1.102 | 701 / 701 |
| | 16 | 5,657 (5,932 MB/s) | 6,033 (6,326 MB/s) | 0.94 | 2.68 / 6.22 | 2.43 / 7.19 | 1,021 / 773 |
| | 128 | 5,240 (5,495 MB/s) | 5,115 (5,364 MB/s) | 1.02 | 23.2 / 38.0 | 21.3 / 108 | 1,100 / 856 |
| `PUT` 100 MiB | 1 | 2,209 MB/s | 1,699 MB/s | 1.31 | 43 / 49 | 61 / 71 | 59,041 / 62,469 |
| | 16 | 3,097 MB/s | 3,845 MB/s | 0.81 | 417 / 1,475 | 333 / 1,833 | 99,635 / 89,982 |
| | 128 | 3,803 MB/s | 4,383 MB/s | 0.86 | 3,219 / 5,033 | 2,572 / 4,825 | 91,141 / 104,928 |
| `PROPFIND` 1,000 entries | 1 | 152 (108 MB/s) | 40 (24 MB/s) | 3.80 | 6.5 / 7.3 | 24.9 / 26.1 | 6,461 / 27,882 |
| | 16 | 818 | 200 | 4.09 | 18.9 / 39.2 | 78.0 / 123 | 9,517 / 38,479 |
| | 128 | 831 | 212 | 3.92 | 152 / 256 | 525 / 1,779 | 9,606 / 36,957 |
| `COPY` 4 KiB | 1 | 11,386 | 11,594 | 0.98 | 0.086 / 0.109 | 0.083 / 0.110 | 71 / 90 |
| | 16 | 72,288 | 81,946 | 0.88 | 0.172 / 0.881 | 0.175 / 0.541 | 103 / 91 |
| | 128 | 65,415 | 63,514 | 1.03 | 1.73 / 8.07 | 1.10 / 13.6 | 122 / 121 |
| `MOVE` 4 KiB | 1 | 17,470 | 19,898 | 0.88 | 0.054 / 0.071 | 0.048 / 0.073 | 40 / 49 |
| | 16 | 80,911 | 112,808 | 0.72 | 0.184 / 0.421 | 0.120 / 0.404 | 64 / 58 |
| | 128 | 52,615 | 56,357 | 0.93 | 2.58 / 3.45 | 2.52 / 7.97 | 66 / 70 |
| `LOCK` + `UNLOCK` | 1 | 24,340 | 25,351 | 0.96 | 0.041 / 0.054 | 0.037 / 0.089 | 24 / 32 |
| | 16 | 214,475 | 208,140 | 1.03 | 0.066 / 0.201 | 0.060 / 0.227 | 32 / 30 |
| | 128 | 306,528 | 259,445 | 1.18 | 0.355 / 1.264 | 0.403 / 1.819 | 25 / 28 |

- The large `PUT`s are bound by the disk's writeback, and both servers had rounds that stalled on
  it (the slowest round of a 1 MiB or 100 MiB `PUT` cell ran at 2–20% of the median, for either
  server). Read those rows as a tie within that noise, except a single client, where akio's 256
  KiB buffered writes into the temporary file lead by 1.3×.
- `PROPFIND` is 3.8–4.1× Go: for allprop, x/net/webdav opens each member twice through its
  generic `FileSystem` interface (once for its properties, once more to find its content type);
  akio-webdav lists the directory once, stats each member, and writes the XML into one buffer.
- **Small `PUT`s stay behind, by design.** akio-webdav writes a `PUT` into a temporary file in the
  same directory and renames it over the target when the body is complete (ADR-213), so a reader
  never sees a half-written file and a failed upload leaves the old one. That is two changes to
  the directory (create, rename), and Linux takes the directory's inode lock exclusively for each:
  with 16 or 128 clients writing into one collection, the kernel spins on it (`osq_lock` and
  `rwsem_spin_on_owner` were 28% of the server's CPU at 16 clients). akio's own region locks
  are per target (the file exclusive, its parent shared) and are not held while the body is
  written. `webdav.Dir` opens the existing file with `O_TRUNC` and writes into it: no directory
  change, but a reader can see a truncated or half-written file, and an upload that fails half
  way leaves it so. `O_TMPFILE` would not help: replacing an existing file still needs a link and
  a rename. At one client, without contention, the gap is 0.82×: the temporary file's create,
  the random name and the extra pool hop between checking the request and writing the body.
- **`MOVE` and `COPY`** were 0.60–0.83× before this run: `LocalFs` checked that every path stays
  inside its root by canonicalizing it (glibc's `realpath`, a `readlink` per component of the
  whole local path), several times per request. It now `lstat`s each component of the request
  path below the (canonical) root and canonicalizes only when one is a symbolic link; the
  refusals are unchanged (`local_fs_refuses_links_out_of_the_root` has more cases). Same-run A/B
  of the two builds (2 rounds): `MOVE` +29% / +20% / +10% at 1 / 16 / 128 clients, `COPY` +21% /
  +13% / +3%, `PROPFIND` +18%, `GET` 4 KiB +10%, `LOCK` +6%, `PUT` 4 KiB +3–8%, with CPU per
  request down by the same share. What is left of `MOVE`'s gap is that check (an `lstat` per
  component, about a quarter of the CPU of a `MOVE`) and the rename itself; `webdav.Dir` joins
  the path as a string and follows links out of its root.
- The logical-pool hop per request is not where the time goes: `GET` and `LOCK` run on the pool
  too and are ahead of Go, and the region-lock table (`Regions::take`) was 1% of a `MOVE`'s
  profile.

### Work stealing: two drivers and a hub (ADR-226, same-run A/B, 2026-12-02)

gpu51, the HttpArena entries, 8 workers, main against the branch, 3 rounds in turned order
(CPU per request from the cgroup's exact CPU time):

| | main (1 driver) | hub, 2 drivers |
|---|---:|---:|
| latency-1m mean | 0.78–1.04 ms | **0.16–0.36 ms** |
| latency-1m p99 | 4.4–9.9 ms | **2.2–3.4 ms** |
| latency-1m CPU per request | 7.29–7.32 µs | 7.95–7.98 µs |
| latency-10k CPU per request | 9.09–9.23 µs | 10.21–10.47 µs |
| baseline req/s | 1.064M | 1.061M |

Every other HttpArena profile (2 rounds, the hub before ADR-226's wake of hub waiters): within
−3.7% to +0.5% req/s but echo-ws and echo-ws-pipeline at 512 connections (+9.9%, +11.7%) and
echo-ws-limited at 512 (+2.7%); p99 lower on most profiles at 4096 connections and more.
skew-bench (2 drivers against 1): throughput 1.001–1.041×, p50 lower, p99 1.01–1.23×. Tables in
ADR-226.

### `async` at 32000 connections (ADR-229, same-run A/B, 2026-12-03)

gpu51, HttpArena `async` (`GET /delay/10`, 32000 connections), the event-loop entry built from
main (e2d122ea) and from the change, on io_uring and on epoll, 3 rounds in turned order under
`quiet.sh`. Best of three passes; peaks from the server cgroup's `memory.stat`:

| | io_uring main | io_uring ADR-229 | epoll main | epoll ADR-229 |
|---|---:|---:|---:|---:|
| req/s, rounds 1–3 | 760k / 795k / 732k | 803k / 767k / 786k | 649k / 651k / 649k | 651k / 653k / 646k |
| req/s, mean | 762k | 785k (1.030×) | 650k | 650k (1.000×) |
| anonymous memory peak | 115 / 117 / 115 MiB | 112 / 110 / 114 MiB | 78 / 79 / 80 MiB | 76 / 76 / 74 MiB |

io_uring's +3.0% is within its ±4% spread between rounds. On epoll the gap to viltrum is in the
kernel: at 49 ms latency (32000 / 650k), above Linux's 40 ms delayed-ACK floor, the kernel sends
1.47 segments per response against viltrum's 1.02 (`nstat`, 0.154 delayed ACKs per response
against 0.002). That costs 8.2K kernel cycles per request. Profiles and the breakdown are in
ADR-229.

### Event-loop memory (ADR-233, same-run A/B, 2026-12-03)

gpu51, HttpArena's event-loop entry built from main (07e21ec2) and from ADR-233, on io_uring and
on epoll, 3 rounds in turned order under `quiet.sh`. Best of three passes; peaks from the server
cgroup's `memory.stat` (two out-of-range readings left out, marked –):

| | io_uring main | io_uring ADR-233 | epoll main | epoll ADR-233 |
|---|---:|---:|---:|---:|
| `async` 32000c req/s, rounds 1–3 | 812k / 800k / 814k | 722k / 831k / 785k | 654k / 654k / 652k | 651k / 652k / 653k |
| `async` req/s, mean | 809k | 780k (0.964×) | 653k | 652k (0.998×) |
| `async` anonymous peak | 112 / 108 / 109 MiB | 88 / 88 / 90 MiB | 77 / 74 / 78 MiB | 68 / 77 / 78 MiB |
| `baseline` req/s, mean | 1,277k | 1,274k (0.998×) | 1,126k | 1,127k (1.001×) |
| `baseline` anonymous peak | 52 / 55 / – MiB | 31 / 31 / 29 MiB | – / 10 / 10 MiB | 9 / 9 / 10 MiB |
| `pipelined` req/s, mean | 8,623k | 8,618k (0.999×) | 8,069k | 8,083k (1.002×) |
| `pipelined` anonymous peak | 55 / 53 / 56 MiB | 30 / 29 / 28 MiB | 10 / 10 / 10 MiB | 9 / 9 / 9 MiB |

io_uring's provided buffers held 32 MiB at any load; incremental consumption and circulation by load
cut 21–26 MiB of it. io_uring `async` at 0.964× had all three rounds inside main's spread; a 6-round
re-run (main fca358de) measured 798.0k → 800.6k req/s (1.003×), 6.67K user instructions per request
on both, anonymous peak 110.8 → 84.7 MiB. epoll gains only the 24-byte smaller connection slot. See
ADR-233.

### HTTP/3 against fib (ADR-235, same-run A/B, 2026-12-03)

gpu51, HttpArena's H/3 entry built from main (f33b8832) and from each variant, server on CPUs
0-3,8-11, h2load-h3 (`-c 64 -m 64 -t 8`) on CPUs 4-7,12-15. Each variant ran 3 rounds in turned
order, 3 × 5 s per profile, under `quiet.sh`. The table gives mean req/s and, in brackets, the
server's CPU (% of one CPU). Variants:
- `q`: ADR-235, no QPACK dynamic table for the peer's encoder by default.
- `srv`: a receive batch's replies sent together at its end, server connections only (not
  taken).
- `sq`: both.

aegon's row comes from a run earlier the same day (same harness; main measured 1,967,924 and
398,443 there).

| | main | `q` (ADR-235) | `srv` | `sq` | fib | aegon |
|---|---:|---:|---:|---:|---:|---:|
| `baseline-h3` | 1,982,646 (210%) | 2,036,528 (226%), 1.027× | 1,998,357 (205%), 1.008× | 2,069,149 (218%), 1.044× | 2,090,307 (392%) | 2,008,080 (316%) |
| `static-h3` | 396,698 (437%) | 400,343 (445%), 1.009× | 397,875 (436%), 1.003× | 402,555 (445%), 1.015× | 400,061 (498%) | 400,423 (546%) |

h2load-h3 uses 711-719% of its 8 CPUs against every server, so a server's score follows the
client's cost per request:
- A QPACK dynamic table for the client's encoder made h2load spend more CPU on encoding than the
  37 bytes it saved per request (49 against 86 bytes on the wire).
- akio's replies left as one ~650-byte packet per request datagram: 462k server-to-client packets
  in 6 s, against fib's 260k packets of ~1,270 bytes. Sending a batch's replies together at its
  end cut this to 360k, but `quic-bench h3` below shows what that costs a pipelining akio
  client.

`quic-bench` (`crates/akio-h3/examples/quic-bench.rs`, loopback, CPUs 2-5), 5 rounds in turned
order, mean:

| | main | `q` (ADR-235) | `srv` | `sq` |
|---|---:|---:|---:|---:|
| HTTP/3 GET, one connection, 64 in flight | 704,313 req/s | 840,801 req/s (1.19×) | 526,335 req/s (0.75×) | 702,906 req/s (1.00×) |
| bulk 2048 MB | 19,080 Mbit/s | 18,801 Mbit/s | 19,357 Mbit/s | 19,296 Mbit/s |

Bulk runs QUIC streams without HTTP/3, so ADR-235 does not reach it; its spread there is noise.
The batch-end replies held both the client's next requests and the server's replies to the ends
of their batches, so the pipeline ran in lock step. An earlier run with the change on both sides
measured 706k → 531k. Only ADR-235 is taken.

### WebSocket echo path trimmed (ADR-244, same-run A/B, 2026-12-05)

HttpArena on gpu51 (`lesismal` fork, server CPUs 0-3,8-11, load generators in Docker on the other
eight). 13 entries built from `main` `a47c2589`, 3 rounds in turned order under `quiet.sh`, each
profile best of 3 × 5 s; median msg/s and, in brackets, the median of the per-round ratios
(min–max) against `main` of the same scheduling. tuned = event loops on io_uring, evloop = event
loops on epoll, steal = work stealing on epoll.

| Profile, connections | tuned `main` | tuned ADR-244 | evloop `main` | evloop ADR-244 | steal `main` | steal ADR-244 |
|---|---:|---:|---:|---:|---:|---:|
| `echo-ws-pipeline` 512c | 20,985,000 | 21,599,000 (1.029, 1.018–1.040) | 18,896,000 | 19,545,000 (1.034, 1.022–1.036) | 18,143,000 | 18,712,000 (1.033, 1.030–1.034) |
| `echo-ws-pipeline` 4096c | 20,052,000 | 20,637,000 (1.029, 1.027–1.031) | 18,343,000 | 18,805,000 (1.025, 1.024–1.026) | 17,531,000 | 18,031,000 (1.030, 1.025–1.031) |
| `echo-ws-pipeline` 16384c | 16,325,000 | 16,630,000 (1.019, 1.006–1.030) | 15,271,000 | 15,720,000 (1.024, 1.022–1.044) | 14,962,000 | 15,171,000 (1.014, 1.004–1.022) |
| `echo-ws` 512c | 1,463,000 | 1,473,000 (1.007, 1.006–1.007) | 1,310,000 | 1,312,000 (0.999, 0.996–1.001) | 1,247,000 | 1,255,000 (1.004, 1.003–1.022) |
| `echo-ws` 4096c | 1,425,000 | 1,432,000 (1.005, 1.003–1.018) | 1,278,000 | 1,289,000 (1.009, 0.996–1.011) | 1,222,000 | 1,228,000 (1.005, 1.004–1.009) |
| `echo-ws` 16384c | 1,131,000 | 1,134,000 (1.002, 0.998–1.003) | 1,061,000 | 1,067,000 (1.008, 0.996–1.013) | 1,031,000 | 1,028,000 (0.994, 0.993–1.010) |
| `baseline` 4096c | 1,304,000 | 1,302,000 (0.995, 0.995–1.000) | 1,144,000 | 1,137,000 (0.998, 0.985–1.003) | 1,081,000 | 1,084,000 (1.004, 0.996–1.005) |

The same run measured one clock read per batch of data callbacks instead of one per callback
(not landed, see ADR-244): alone 0.992–1.010 on every row and scheduling; with callback timing
switched off entirely (io_uring, `main`) 1.000–1.012. Server CPU and memory were the same for
every entry of a scheduling (8 CPUs busy; 11–23 MiB at 512 connections, 164–187 MiB at 16384).

### WebSocket against aegon in the same run (ADR-244 addendum, 2026-12-05)

HttpArena on gpu51 (`lesismal` fork, server CPUs 0-3,8-11), `quiet.sh`, 3 rounds in rotated order,
best of 3 × 5 s per cell. akio `main` `02d6eedc` as akio-tuned (event loops, io_uring),
akio-evloop (event loops, epoll) and akio (work stealing, epoll). aegon's msg/s, then akio's ratio
to it (median of the per-round ratios, min–max).

| Profile, connections | aegon | akio-tuned | akio-evloop | akio |
|---|---:|---:|---:|---:|
| `echo-ws` 512 | 1,509,000 | 0.973 (0.966–0.983) | 0.870 (0.866–0.871) | 0.834 (0.826–0.836) |
| `echo-ws` 4096 | 1,467,000 | 0.976 (0.975–0.976) | 0.878 (0.876–0.882) | 0.834 (0.833–0.836) |
| `echo-ws` 16384 | 1,119,000 | 1.018 (1.015–1.019) | 0.956 (0.955–0.959) | 0.926 (0.921–0.931) |
| `echo-ws-pipeline` 512 | 21,691,000 | 0.998 (0.991–1.021) | 0.900 (0.898–0.926) | 0.866 (0.861–0.887) |
| `echo-ws-pipeline` 4096 | 20,599,000 | 1.001 (0.980–1.016) | 0.917 (0.912–0.933) | 0.872 (0.868–0.894) |
| `echo-ws-pipeline` 16384 | 16,266,000 | 1.034 (1.014–1.078) | 0.973 (0.971–0.998) | 0.943 (0.942–0.968) |

`perf` at 512 connections: on `echo-ws` kernel cycles per message are equal (28,818 against
28,855) and akio takes 1,512 user cycles against 962, in its io_uring loop and connection write
path, not in WebSocket decoding; on `echo-ws-pipeline` akio is level (kernel +0.7% per send, user
−4%). Details in ADR-244's addendum.

### gRPC without `date`, HPACK literal memo (ADR-243, same-run A/B, 2026-12-04)

HttpArena on gpu51 (`lesismal` fork, server CPUs 0-3,8-11, load generators in Docker on the other
eight), images built like the akio-tuned entry (event loops on io_uring). 3 rounds in turned order
under `quiet.sh`, each profile best of 3 × 5 s; median req/s, median server CPU (% of one CPU) in
brackets. `ab1` isolates the field: one image built from `main` with an experiment switch that
removes `date` from every HTTP/2 response. `ab3` is `main` (that image, switch off) against
ADR-243 itself.

| `ab1` | with `date` | without | ratio (per round) | aegon |
|---|---:|---:|---:|---:|
| `unary-grpc` 256c | 3,170,000 (633%) | 3,256,000 (628%) | 1.027 (1.023–1.029) | 3,278,000 (626%) |
| `unary-grpc` 1024c | 3,051,000 (647%) | 3,137,000 (634%) | 1.028 (1.024–1.029) | 3,139,000 (700%) |
| `unary-grpc-tls` 256c | 3,086,000 (618%) | 3,169,000 (599%) | 1.027 (1.023–1.029) | 3,122,000 (643%) |
| `unary-grpc-tls` 1024c | 2,903,000 (649%) | 2,983,000 (620%) | 1.028 (1.026–1.028) | 2,910,000 (693%) |

| `ab3` | `main` | ADR-243 | ratio (per round) | CPU per request |
|---|---:|---:|---:|---:|
| `unary-grpc` 256c | 3,174,000 (628%) | 3,251,000 (564%) | 1.025 (1.022–1.027) | −12% |
| `unary-grpc` 1024c | 3,051,000 (649%) | 3,141,000 (571%) | 1.030 (1.025–1.032) | −15% |
| `baseline-h2` 256c | 6,616,000 (647%) | 6,601,000 (561%) | 0.997 (0.996–0.998) | −13% |
| `baseline-h2` 1024c | 6,373,000 (629%) | 6,380,000 (570%) | 1.001 (1.001–1.001) | −10% |
| `baseline-h2c` 256c | 6,964,000 (723%) | 6,965,000 (578%) | 1.001 (0.998–1.004) | −20% |
| `baseline-h2c` 1024c | 6,798,000 (671%) | 6,814,000 (572%) | 1.002 (1.002–1.004) | −15% |
| `baseline-h2c` 4096c | 6,193,000 (616%) | 6,198,000 (528%) | 0.999 (0.990–1.005) | −14% |
| `json-h2c` 1024c | 1,986,000 (809%) | 1,987,000 (807%) | 1.000 (0.999–1.002) | 0% |
| `json-h2c` 4096c | 1,923,000 (818%) | 1,926,000 (776%) | 1.002 (0.997–1.003) | −5% |

h2load is the limit on these profiles (the servers use 5.3–7.3 of their 8 CPUs, json-h2c aside),
so a header field fewer per gRPC response shows as requests, and the memo as server CPU.
`json-h2c` rotates over many paths and misses the memo every time.

### HTTP/3 date option (ADR-238, same-run A/B, 2026-12-04)

Same harness as "HTTP/3 against fib" below the ADR-235 run: one HttpArena H/3 image built from
the ADR-238 branch, with `H3Config::date_header` read from the environment (`on`: the default;
`off`: no `date`), and fib alongside. 3 rounds in turned order, 3 × 5 s per profile, under
`quiet.sh`. Mean req/s, server CPU (% of one CPU) in brackets.

| | `on` (default) | `off` | fib |
|---|---:|---:|---:|
| `baseline-h3` | 2,038,905 (221%) | 2,137,906 (217%), 1.049× | 2,090,294 (390%) |
| `static-h3` | 402,651 (440%) | 404,700 (439%), 1.005× | 400,212 (497%) |

An earlier run with experimental switches isolated the parts of the response head (`baseline-h3`,
against akio as is at 2,030,600; fib 2,090,643): `date` as a literal 0.990×, `content-type`
matching static entry 54 1.009×, no `date` 1.052×, both 1.066×. h2load-h3 is the bottleneck and
spends its time on work per header field; fib's HTTP/3 responses had one field fewer (no `date`).

### monoio (2026-11-21, same run, `tools/bench-ref/monoio-ref`)

A separate run, not part of the 2026-11-15 campaign: same host, same harness, same pinning and
rounds (median of 3 rounds of 5 s, `±` as above), from commit `e1129f98`, with monoio 0.2.4 added
next to `akio`, tokio and hyper. Every column in a table comes from the same run, so compare within
a table rather than with the campaign tables above (`akio`'s memory rows moved since then).
The HTTP rows come from the first pass. The echo and memory rows come from a second pass two hours
later with the same binaries: the first pass ran with the shell's 1024-descriptor limit, which
broke the 1024-connection echo cases and the memory runs. The host was quiet during both passes
(only the bench processes on the CPUs), but the load average had not decayed from earlier jobs
when they started (6.3 and 12.7).

**monoio-ref** is thread-per-core like `akio`: 4 threads, each with its own monoio runtime and its
own `SO_REUSEPORT` listener; `monoio-uring` uses the io_uring driver (1024 entries) and
`monoio-epoll` the legacy (epoll) driver. TCP echo is a read/`write_all` loop, the same handler as
`bench-server` and `tokio-ref`. HTTP/1.1 is a **minimal hand-written responder**: httparse on the
read buffer, a `match` on the path, the response written into one output buffer per read batch
(pipelined requests answered in one write), a `Date` header cached per thread, the JSON body
serialised per request with serde_json. Its response is the same 130 bytes `akio`'s `http-bench`
sends for `/plaintext` (status line, `Content-Type`, `Content-Length`, `Date`, body), but it has no
router, request or response object, header map, or connection state machine. monoio has no HTTP
server of its own beyond such a loop (monoio-http is a separate crate, not measured), and no HTTP/2 or
TLS listener is measured.

HTTP/1.1 (requests/s, 256 connections, `h2load --h1`, pipelining `-m 16`):

| Case | akio-epoll | akio-uring | hyper | monoio-uring | monoio-epoll |
|---|---:|---:|---:|---:|---:|
| `GET /plaintext` | 696,854 (±17%) | 700,768 (±8%) | 643,562 | 881,367 (±11%) | 741,333 (±11%) |
| `GET /plaintext`, pipelined ×16 | 4,322,201 (±5%) | 4,321,865 (±8%) | 754,404 (±9%) | 7,921,846 | 6,919,708 (±8%) |
| `GET /json` | 662,192 (±6%) | 736,998 (±9%) | 624,301 | 900,928 | 734,315 (±10%) |

TCP echo (requests/s; message size × connections):

| Load | akio-epoll | akio-uring | tokio | monoio-uring | monoio-epoll |
|---|---:|---:|---:|---:|---:|
| 64 B × 64 | 706,547 (±6%) | 733,788 (±11%) | 724,719 | 786,760 | 624,480 |
| 64 B × 256 | 698,432 | 764,664 | 744,965 | 797,432 (±15%) | 678,869 (±19%) |
| 64 B × 1024 | 726,553 (±20%) | 791,075 (±4%) | 754,597 (±10%) | 836,726 | 705,594 |
| 1 KiB × 64 | 675,190 (±13%) | 756,785 (±23%) | 701,517 | 749,488 | 593,584 (±10%) |
| 1 KiB × 256 | 721,026 (±8%) | 692,644 (±10%) | 724,442 | 809,909 (±4%) | 649,071 (±7%) |
| 1 KiB × 1024 | 722,416 | 748,299 | 592,807 (±19%) | 828,701 | 664,771 |
| 16 KiB × 64 | 370,764 (±8%) | 414,190 | 443,602 | 432,135 (±4%) | 377,337 (±6%) |
| 16 KiB × 256 | 396,327 | 400,136 (±7%) | 440,823 | 448,014 | 359,079 (±6%) |
| 16 KiB × 1024 | 420,904 | 407,363 (±4%) | 438,138 (±6%) | 458,455 | 420,380 |

Memory per connection (bytes, 10,000 connections idle after one exchange, `tools/bench/mem.sh`, 3
rounds, all within ±1%; tokio-ref and monoio-ref read with a 4 KiB buffer here, `TOKIO_REF_BUF`,
`MONOIO_REF_BUF`):

| Connection state | akio-epoll | akio-uring | tokio | hyper | monoio-uring | monoio-epoll |
|---|---:|---:|---:|---:|---:|---:|
| TCP after one 64 B echo | 675 | 724 | 5,008 | – | 4,692 | 4,712 |
| HTTP/1.1 keep-alive after one request | 1,087 | 1,139 | – | 17,446 | 8,987 | 9,006 |

What this shows:

- **TCP echo**: monoio-uring is 0.99–1.17× akio-uring and the fastest column in most rows;
  monoio-epoll is 0.88–1.02× akio-epoll. The rows sit at the same 0.6–0.85 M plateau as in the
  campaign, which points at the closed-loop client as much as at the servers (see above), so read
  them as "same class, monoio's io_uring driver a little ahead".
- **Keep-alive HTTP/1.1**: monoio-uring is 1.26× akio-uring for `/plaintext` and 1.22× for
  `/json`; monoio-epoll is 1.06–1.11× akio-epoll, inside the spread. **Pipelined**: monoio-uring
  is 1.83× and monoio-epoll 1.60× `akio`. With one read and one write per batch of 16 requests on
  both sides, the difference is the work per request: `akio` runs every request through
  akio-http (parser, router, request and response objects, header handling), monoio-ref through
  httparse and a fixed response. So these rows measure `akio`'s HTTP/1 framework overhead
  against a near-empty handler more than monoio against `akio`'s runtime; they are also an upper
  bound worth chasing in `akio`'s HTTP/1 pipelined path.
- **Memory**: `akio` keeps no read buffer per idle connection (epoll reads into a per-thread
  buffer; io_uring uses its provided-buffer ring), 0.7–1.1 KB per connection. monoio's I/O takes
  ownership of the buffer for the whole read, so an idle connection waiting in `read` holds its
  buffer: 4.7 KB with a 4 KiB buffer for echo and 9 KB for HTTP/1.1 (read buffer plus the output
  buffer monoio-ref keeps). That is a property of monoio-ref's design as much as of monoio (a
  handler could release its buffers between requests), but it is the natural way to write it.
- With 7.9 M requests/s here, h2load's HTTP/1.1 pipelined ceiling on this host is above the 4–5 M
  noted under Limits; that figure stands for HTTP/2.

### HTTP/1 client against hyper and reqwest (M15-T12, one window, 2026-12-10)

The HTTP/1.1 client alone: akio's `Client` against hyper 1's pooled client and reqwest 0.13's
default client, all three driving the same `http-bench` server (`GET /plaintext`) in another
process with the same loops: 2 client threads, 64 (or 8) keep-alive request loops, one request in
flight per loop, one warm-up request, 5 rounds of 5 s, a fresh server per run, the client order
rotated by round; medians, `±` is half the min–max spread. Server on CPUs 0-3 (4 I/O threads),
clients on 4-7 and 12-15, under `quiet.sh run` on the benchmark host (Ryzen 7 7800X3D, Linux
7.0.0-44, load average 2.42 1.80 1.36 at the window start, the tail of the build before it and near
2.5 during the window from its own 6 threads; `fit-llm` stopped for the window). The client and
server binaries are from commit `1fc349c6`. Raw rows, the per-round lines and the one command are in
[bench/results/http1-client-2026-12-10](../bench/results/http1-client-2026-12-10/report.md).

| Client | 64 loops, req/s | CPU/req | 8 loops, req/s | CPU/req |
|---|---:|---:|---:|---:|
| akio `Client` | **306,078** (±0.8%) | **6.52 µs** | **282,674** (±1.4%) | **7.07 µs** |
| hyper (pooled) | 257,000 (±0.5%) | 7.71 µs | 254,182 (±0.5%) | 7.85 µs |
| reqwest (default) | 186,426 (±0.8%) | 10.64 µs | 180,329 (±0.8%) | 11.01 µs |

- **Ahead of both references at the same thread count.** akio does 1.19× hyper's pooled client and
  1.64× reqwest's requests/s at 64 loops (1.11× and 1.57× at 8), at 0.85× hyper's and 0.61×
  reqwest's CPU per request (0.90× and 0.64× at 8).
- **The client is the limit in every column.** With 2 client threads the client process spends
  1.98–2.00 CPU-seconds per wall second, so requests/s follows 2 threads / CPU per request and the
  ranking is CPU per request. The server is not the limit (the same 4-thread `http-bench`, whose
  keep-alive HTTP/1.1 capacity in the campaign is 729k req/s with h2load).
- akio sends one request field (`User-Agent: akio-http`) that hyper's client does not (reqwest
  sends `Accept: */*`), so against hyper the comparison is conservative for akio. The references
  are as their defaults ship, not tuned.
- Not measured: TLS, pipelined client requests, streamed request bodies, the h2 client, latency
  percentiles; the in-process `client-bench` mode (its own server on the same threads) is separate.

### SRTP against libsrtp (M15-T22, one window, 2026-12-15)

`akio-srtp` against Cisco's libsrtp (main at `052aa296`, its OpenSSL 3.0.13 crypto backend), the
same loop and cases on both sides: one SSRC, packets in order, batches of 1024, protect and
unprotect out of place into reused buffers (`protect_rtp_into` / `unprotect_rtp_into` against
`srtp_protect` / `srtp_unprotect`), the 10 profiles both have (AEAD AES-GCM 128/256, AES-CM
128/192/256 with HMAC-SHA1-80/32 tags, NULL-HMAC-SHA1-80/32), 160 and 1200 B payloads, 100,000
packets per case, best of 5 runs per process run; 5 alternating rounds per side on CPU 2 under
`quiet.sh run`, medians. Host Ryzen 7 7800X3D, Linux 7.0.0-44, load 0.07 0.09 0.94 at the window
start (0.81 at its end, the benchmark's own two single-thread runs); `fit-llm` stopped by
`quiet.sh` and inactive throughout. Commit `729ff045`. Full per-case table, raw lines and the one
command: [bench/results/srtp-2026-12-15](../bench/results/srtp-2026-12-15/report.md).

| Case | akio protect, ns | libsrtp protect, ns | akio / libsrtp | akio unprotect, ns | libsrtp unprotect, ns | akio / libsrtp |
|---|---:|---:|---:|---:|---:|---:|
| AEAD AES-128-GCM, 160 B | 79.0 | 181.6 | **0.44** | 84.7 | 168.0 | **0.50** |
| AEAD AES-128-GCM, 1200 B | 156.8 | 291.2 | **0.54** | 161.2 | 275.3 | **0.59** |
| AEAD AES-256-GCM, 160 B | 81.9 | 184.1 | **0.44** | 87.8 | 168.2 | **0.52** |
| AEAD AES-256-GCM, 1200 B | 168.2 | 301.2 | **0.56** | 172.0 | 285.6 | **0.60** |
| AES-CM 128/192/256 x HMAC-SHA1-80/32, 160 B | 190.5–200.5 | 313.6–316.4 | **0.61–0.63** | 202.7–213.4 | 310.4–315.1 | **0.65–0.68** |
| AES-CM 128/192/256 x HMAC-SHA1-80/32, 1200 B | 676.6–698.8 | 809.3–826.0 | **0.84–0.85** | 681.1–703.8 | 800.6–823.6 | **0.84–0.86** |
| NULL-HMAC-SHA1-80/32, 160 B | 154.6–154.9 | 227.3–227.7 | **0.68** | 163.5–164.6 | 227.6–227.7 | **0.72** |
| NULL-HMAC-SHA1-80/32, 1200 B | 592.8–592.9 | 658.9–659.6 | **0.90** | 598.1–599.1 | 647.6–648.7 | **0.92** |

The AES-CM and NULL rows give the range over their 6 (resp. 2) profiles and the range of their
per-case ratios; the 20 cases are in the results report.

- **Faster in all 20 cases and in both directions**: 0.44–0.90 of libsrtp's protect time and
  0.50–0.92 of its unprotect time (geometric mean 0.68 / 0.72; 1.1–2.3x faster).
- AEAD AES-GCM 0.44–0.60 (1.7–2.3x), AES-CM 0.61–0.86, NULL 0.68–0.92. The old note that "AES-CM
  rests on the slower AES-CTR" no longer holds after ADR-222's AES-CTR loop: AES-CM at 1200 B is
  677–699 ns against libsrtp's 809–826, at 160 B 191–201 against 314–316.
- libsrtp's OpenSSL 3.0.13 backend runs the host's AES-NI / VAES code, so the gap is not a
  missing AES acceleration on its side. The gap narrows with size on the HMAC-SHA1 profiles (the
  fixed per-packet work dominates at 160 B; the NULL 1200 B case, 593 against 659 ns, is the tag
  path alone).
- Not compared: AES-f8 and SEED (akio-srtp only, no libsrtp profile), RTCP, MKI / re-keying,
  RFC 6904 / 9335 header-extension encryption and cryptex, libsrtp's other crypto backends
  (NSS, internal), non-x86 hosts.

### WebRTC media path: per-packet allocations (M15-T24, same-run A/B, 2026-12-16)

The `webrtc-bench` A/B the earlier WebRTC rows use: base `main` at `d79ebdb7` against the branch
`83a23412` (the code change `408837ac` plus its harness), each in its own target directory,
default configuration (no estimator, no pacing),
pinned to CPUs 2-9 under `quiet.sh`, 7 rounds of 5 s per side and mode, a fresh process per run,
the order within a round reversed every other round, two quiet windows (16:37-16:43Z and
16:44-16:50Z; `fit-llm` stopped and inactive in every round, `df` 50G before and after, load
0.27 0.58 0.39 at the second window's start). Full table, changes and raw lines:
[bench/results/webrtc-2026-12-16](../bench/results/webrtc-2026-12-16/report.md).

| Mode | metric | window 1, base → new | new / base | window 2, base → new | new / base |
|---|---|---:|---:|---:|---:|
| media | MB/s | 163.5 → 169.7 | **1.038** | 163.7 → 169.3 | **1.034** |
| dc | MB/s | 141.4 → 141.5 | 1.001 | 141.8 → 141.2 | 0.996 |
| audio | thousand frames/s | 46.8 → 45.7 | 0.976 | 46.7 → 45.6 | 0.976 |
| audio | CPU us/frame | 9.4 → 9.1 | **0.972** | 9.3 → 9.1 | **0.970** |
| video | thousand frames/s | 47.9 → 48.3 | 1.008 | 47.9 → 48.3 | 1.008 |
| video | CPU us/frame | 9.8 → 9.5 | **0.963** | 9.8 → 9.5 | **0.970** |

- **The media path is faster**: +3.8% and +3.4% MB/s, faster in every round (per-round ratios
  1.032-1.042 and 1.024-1.053). The pass removes per-packet allocations and copies on the
  sender: `RtpHeader::write` walks the negotiated extension map once and writes each value from
  a stack value (no `Vec` per extension value, no sort), a frame's extension values are built
  once instead of per packet, the `CodecParams` clone per frame and per received packet is gone,
  `SendStream`'s history keeps the `RtpHeader` it sent instead of a second ext clone, and the
  transport-wide send log (a `BTreeMap` insert and prune per packet) is kept only when the
  estimator is on and RFC 8888 is not (its results are discarded otherwise; the sequence numbers
  still go out).
- **CPU per frame** falls in the paced modes too: audio 9.4 → 9.1 / 9.3 → 9.1 us (about -3%),
  video 9.8 → 9.5 us (about -3%), and video's paced frames/s is up 0.8%. Audio's paced
  frames/s is 0.976 in both windows: ADR-087's note applies (the mode follows the wall clock; CPU
  per frame is the metric).
- **Data channels unchanged** (1.001, 0.996; ranges straddle 1): no SCTP or DTLS code changed.
- Not measured: the estimator-on path (the send log is kept there), loss and RTX, FEC, TURN/TLS.
  Left: the payload copies into the RTP packet, the retransmission history and the SRTP output;
  in-place SRTP protection and a batched UDP send would each be a public API addition.

## Not measured

- **DPDK** with a real NIC (none on the host); `akio-dpdk` only through its stack benchmark above.
- QUIC and HTTP/3 against quic-go or another implementation (no reference server in the harness).
- hyper over TLS (hyper-ref has no TLS listener); hyper for raw TCP/UDP/WebSocket (not its job).
- Latency percentiles, memory under sustained load (only idle after one exchange), real networks.
- monoio over TLS or HTTP/2 (monoio-ref has neither), and monoio-http; monoio is measured above
  only through the minimal monoio-ref handlers.

## History

Short summaries of the per-area passes; the full tables are in the git history of this file.

- **2026-11-14, shared VM** (aarch64 Docker VM on a laptop, other jobs running, ±20–50% between
  rounds): the first cross-library tables. HPACK Huffman decoding built once took h2c from 292 k to
  1.87 M req/s (×6.4); one clock read per callback, `Headers` in one string and hashing the
  connection tables with a multiply took HTTP/1.1 plaintext +9% and pipelined +17%; inline queue
  heads and boxed HTTP session states cut TCP-after-echo memory 739 → 607 B and HTTP keep-alive
  1,624 → 912 B per connection.
- **HTTP hot paths** (this host, `main` at `df90c0b3` → after): h2 frames parsed in place, decoded
  headers in one reused buffer, HPACK encoded straight into the output, one write per read, flow
  control credited per quarter window, HTTP/1 heads parsed with 32 slots first. h2c 64 × 16
  2.28 M → 4.05 M (epoll), 16 × 128 2.37 M → 4.71 M, HTTP/2 over TLS 1.58 M → 4.03 M (2.5×),
  pipelined HTTP/1.1 +7–8%, keep-alive HTTP/1.1 +1% (kernel-bound). Before the pass `akio` was
  0.52–0.70× fib on HTTP/2; this campaign has it at 1.22–1.34×.
- **Crypto CPU acceleration** (this host, `354f3bc5` → after): AES-128-GCM 16 KiB 364 → 6,484 MB/s
  (17.8×), SHA-256 6.5×, SHA-1 3.6×, CRC-32 7.3×, ChaCha20-Poly1305 3×; P-256 sign 1.46×, verify
  1.67×, Ed25519 verify 1.49×, RSA-2048 1.36–1.38×. TLS records 9–15× faster, handshakes 1.4–1.5×.
- **P-256 and X25519 for TLS handshakes** (this host, CPU 2, median of three alternating rounds,
  `a1cc9b49` → after): P-256 field and order arithmetic in BMI2/ADX assembly behind run-time
  detection, Jacobian scalar multiplication (Booth 5-bit windows, signed comb with mixed
  additions), a scalar inversion chain, X25519 public keys from the Edwards base table and an
  ADX ladder. P-256 sign 34,152 → 59,837 op/s, verify 13,404 → 25,138, ECDH 10,380 → 27,288, key
  generation 54,581 → 108,263; X25519 30,696 → 36,488; Ed25519 sign 67,644 → 89,784; P-384
  1.13–1.47×. Handshakes 3,055 → 5,027/s (X25519, 1.00× rustls) and 2,306 → 4,552/s (secp256r1,
  0.89×).
- **P-256 whole-point assembly** (this host, CPU 2, median of five alternating rounds on a
  loaded host, `7cefa48b` → after): doubling, addition and mixed addition as single `asm!` blocks
  (doublings five to a frame), a 6-bit Booth comb with AVX2 scans for the fixed base, AVX2 scans
  of the ECDH window table, safegcd inversions with assembly divsteps. Against ring in the same
  run: sign 0.77× → 1.25×, key generation 0.94× → 1.33×, verify 0.98× → 1.04×, ECDH 0.94× →
  0.96×; secp256r1 handshakes 0.94× → 1.12× rustls.
- **QUIC datapath** (this host, CPUs 2–5, same-run old/new rounds, `42d67dde` → after): UDP
  GRO on by default (bulk 6.4 → 9.8 Gbit/s: a GSO batch arrives as one receive, no
  `skb_segment` on the way), acknowledgments once per receive batch through an internal
  batch-end hook of the UDP loop (9.5 → 13.6 Gbit/s), sent packets in a ring and received packets
  in pooled buffers (14.3 → 15.1), one clock read per datagram in the UDP loop instead of three
  and the QUIC timer armed once per batch (15.2 → 16.2). HTTP/3 +3–4%, handshakes flat. 64-byte
  UDP echo with GRO on and off (15 alternating rounds each): within the noise of the case
  (±15% at 64 peers; −0.3% to −0.9% with one exchange in flight).
- **HTTP/3** (this host, CPUs 2–5, same-run old/new rounds, `dbc7563f` → after): frames read in
  place, field sections decoded into one reused buffer and copied once into `Headers`, HEADERS
  QPACK-encoded straight into the output with one QUIC write per response, static-table lookups
  without SipHash maps (445 k → 730 k req/s); in-order stream ACKs without the range tree
  (+3.5%), whole requests kept out of the stream table (+2.5%), QPACK integers inline (+2%), the
  first send chunk of a stream inline (+3%), response headers sized once (+1%). 429 k → 839 k
  req/s in all (1.95×). A keyed folded-multiply hasher replaced SipHash on akio-quic's
  connection-ID, connection and peer-address tables: bulk +3%.
- **P-256 point formulas** (this host, CPU 2, median of five alternating rounds on a quiet host,
  `1376b324` → after): OpenSSL's `ecp_nistz256` addition, mixed addition and doubling order in the
  whole-point assembly, a shorter reduction step. Against ring in the same run: ECDH 1.08× →
  1.12×, sign 1.36× → 1.38×, verify 1.08× → 1.10×, key generation 1.36× → 1.40×; handshakes
  unchanged (secp256r1 1.07×, X25519 1.08× rustls).
- **RSA** (this host, CPU 2, three alternating rounds on a quiet host, `7f5c483a` → after): BMI2 +
  ADX Montgomery multiplication and squaring in assembly, the exponentiation on AVX-512 IFMA
  (radix 2⁵²), 5-bit windows with one-pass AVX2 scans, `R²` by squarings or one division. Against
  ring: RSA-2048 sign 0.49× → 1.61×, 3072 0.47× → 1.85×, 4096 0.45× → 2.19×, verify 0.60× →
  1.22×, verify with the key parse 0.09× → 1.02×; RSA-2048 certificate handshakes 0.43× → 1.44×
  rustls.
- **RSA CRT halves interleaved** (this host, CPU 2, `a965d26c` → after): both half-exponentiations
  of a signature in one IFMA loop, their reduction chains overlapping. Against ring: RSA-2048 sign
  1.63× → 2.20×, 3072 1.87× → 2.19×, 4096 2.21× → 2.55×; RSA-2048 certificate handshakes 1.45× →
  1.69× rustls; verification unchanged.
- **RSA verification on IFMA** (this host, CPU 2, `62ea6318` → after): the public operation in
  radix 2⁵² (new 3,072- and 4,096-bit AMMs), 18 products for `e = 65537`, `R²` by a faster
  division. Against ring: verify 1.22× → 3.07× / 1.10× → 3.30× / 1.09× → 3.70× (2048 / 3072 /
  4096), with the key parse 1.02× → 2.35× / 0.95× → 2.64× / 0.95× → 2.90×; sign 2.26× / 2.24× /
  2.60×; RSA-2048 certificate handshakes 1.67× → 1.82× rustls.
- **Wide AES-GCM and CRC** (this host, `a1cc9b49` → after): AES-GCM on VAES + VPCLMULQDQ +
  AVX-512 (512-bit, chosen over 256-bit by measurement) 2.3–2.5× at 16–64 KiB (AES-128 seal
  16 KiB 6,455 → 15,048 MB/s, 0.51× → 1.19× ring), the fused tail 1.8–2.1× at 64 B; TLS 1.3
  records sealed and opened out of place, 2.4× at 16 KiB (0.69× → 1.65× rustls + ring); CRC-32
  folding on 512-bit registers 16 KiB 19,992 → 74,885 MB/s (0.27× → 1.02× crc32fast).
- **AES-GCM leftovers** (this host, `dbc7563f` → after): the AVX-512 kernel takes the whole
  message (AAD, masked last partial group, length block and `E(J0)`; short messages under one
  reduction): AES-128 seal 1 KiB 1.00× → 1.32× ring, 1400 B 1.10× → 1.46×, 64 B 1.11× → 1.29×,
  open 1 KiB 1.04× → 1.22×; a VAES-AVX2 kernel (sixteen blocks in eight ymm) for CPUs without
  AVX-512, 1.55–2.35× the 128-bit kernel on Zen 4; TLS 1.3 records 1 KiB 1.51× → 1.58× rustls +
  ring. The record zero-fill stays (every safe alternative measured slower).
- **TLS record zero-fill removed** (this host, `f34c79e3` → after): the record layer seals and
  opens straight into the output vector's spare capacity (akio-crypto `encrypt_append` /
  `decrypt_append`, a small `unsafe` module; akio-tls stays `forbid(unsafe_code)`): TLS 1.3
  records AES-128-GCM +6.9–8.3% (16 KiB 1.58× → 1.72× rustls + ring), AES-256-GCM +7.4–8.7%,
  ChaCha20-Poly1305 +3.3–6.4%; the AEAD alone out of place +10–11% at 1–64 KiB on VAES-AVX-512.
- **QUIC and TLS hot paths** (this host): the pacer floored the RTT at 1 ms and woke the sender
  per packet; with the measured RTT and burst refills (as quinn-proto does) bulk went 3.4–3.7 →
  5.7 Gbit/s (1.25× quinn-proto) and HTTP/3 171 k → 420 k req/s (7× quinn-proto). TLS records are
  decrypted where they land in the caller's buffer: +5–7% at 16–64 KiB.
- **Deflate** (this host, wave A matcher → zlib-ng strategies): compression 1.03–4× faster at
  levels 2–9 and 1.7–2.9× at level 1, decompression 1.1–1.45× faster; permessage-deflate echo of
  64 B messages 478 k → 643 k/s.
- **Userspace stack** (Apple-silicon laptop, shared): the own stack replaced smoltcp 0.12 with
  6.5–11× the bulk throughput and 11× the sequential connection rate.

This campaign reproduced the per-area figures of the HTTP, QUIC, TLS, crypto and deflate passes
within 1–2% (no regressions there). One memory figure moved: a WebSocket connection after upgrade + one echo cost 3,493 bytes
here against 1,660 in the 2026-11-14 table (the other rows are within 5% of it: idle TCP 600 →
603, HTTP keep-alive 912 → 937, TLS 8,526 → 8,192). It was a real regression, not the change of
host: the 2026-11-14 build measured on this host with the same `mem.sh` gives 1,683, and a
bisection put the jump (1,679 → 3,437) on the commit that replaced flate2 with akio-deflate. The
permessage-deflate wrappers of akio-ws held the new codec state inline (528 B inflater, 1,552 B
deflater; flate2 kept its state behind a pointer), and every connection carries an
`Option<Inflater>` in its decoder and an `Option<Deflater>` in its sender, so ~2 KB was paid even
when compression was not negotiated, as in this benchmark. The state is now boxed: 3,486 → 1,426
bytes (epoll) and 3,485 → 1,414 (uring), below the 2026-11-14 figure.

## Reproducing

See [tools/bench/README.md](../tools/bench/README.md). In short, on a Linux host with h2load, Go
and a fib checkout:

```sh
export CARGO_TARGET_DIR=/path/to/target
FIB_SRC=/path/to/fib tools/bench/build.sh
SRV_CPUS=0-3 CLI_CPUS=4-7,12-15 THREADS=4 CLI_THREADS=8 SECS=5 RUNS=3 \
  tools/bench/http.sh plaintext,pipelined,json,h2,h2many,h2tls,ws
SRV_CPUS=0-3 CLI_CPUS=4-7,12-15 tools/bench/echo.sh
ulimit -n 1048576; MEM_RUNS=3 tools/bench/mem.sh
taskset -c 2-5 $CARGO_TARGET_DIR/release/examples/quic-bench bulk 2048   # also: h3 5 64, handshakes 5 8
cargo run --release -p akio-tls --example tls-bench all 1
cargo run --release -p akio-crypto --example bench; cargo run --release -p akio-crypto --example pk_bench
cargo run --release -p akio-crypto --example gcm-sizes   # AES-GCM by message size against ring
BENCH_LEVELS=1,3,6,9 cargo run --release -p akio-deflate --example bench SOURCES libc.so.6
cargo run --release -p akio-deflate --example pmd_echo
cargo run --release --manifest-path tools/codec-bench/Cargo.toml
tools/codec-bench/corpus.sh DIR   # SILESIA=1 also downloads the Silesia corpus
BENCH_LEVELS=1,3,19 cargo run --release --manifest-path tools/codec-bench/Cargo.toml zstd DIR/*
BENCH_LEVELS=1,4,5,6,11 cargo run --release --manifest-path tools/codec-bench/Cargo.toml brotli DIR/*
cargo run --release -p akio-dpdk --example stack-bench
```

`summarize.py` turns the TSV rows of the network scripts into tables. `start_server` skips ports
that client sockets of an earlier run still hold (bare Linux's ephemeral range starts at 1024).

### Go's regular expression syntax in akio-regex (akit A326, ADR-200, same-run A/B, 2026-11-30)

Measured on gpu51 under `quiet.sh`, `tools/codec-bench` (`regex`: route constraints, whole-segment,
ASCII classes; `logregex`: log-filter patterns, unanchored) pinned to CPU 2. `A` is `main` at
`4eedcbd6`, `B` the branch as first written, `C` the branch as landed (the new syntax's parse
functions `#[cold]` and `#[inline(never)]`). 8 rounds for B, 6 for the others, the order within a
round reversed every other round; medians of akio-regex's time per call. `B / A, aligned`: both
built with `-C llvm-args=-align-loops=64`.

| Case | A, ns | B / A | B / A, aligned | C / A |
|---|---:|---:|---:|---:|
| `[0-9]+` on "1234567" | 5.7 | 1.035 | 1.000 | 1.000 |
| `\d{4}-\d{2}-\d{2}` on "2026-11-14" | 7.7 | 1.000 | 1.000 | 0.987 |
| `[a-z0-9_-]{3,16}` on "akio-http_user" | 10.6 | 0.995 | 1.000 | 1.000 |
| `(?:v[0-9]+\|latest)` on "latest" | 5.1 | 1.039 | 1.000 | 1.000 |
| `[0-9]+` on "12345x" | 5.3 | 1.094 | 0.990 | 0.925 |
| `compile \d{4}-\d{2}-\d{2}` | 7,353.0 | 0.990 | 0.997 | 0.984 |
| `connection reset` (86 B) | 7.1 | 1.000 | 0.993 | 1.000 |
| `timeout\|refused\|unreachable` (86 B, no match) | 85.5 | 0.999 | 1.000 | 0.999 |
| `(?i)CONNECTION (reset\|refused)` (86 B) | 63.7 | 0.999 | 1.001 | 0.999 |
| `\b\d+ms\b` (86 B) | 85.5 | 1.001 | 1.001 | 1.001 |
| `conn \d+\.\d+\.\d+\.\d+:\d+` (86 B) | 30.9 | 1.081 | 1.000 | 0.995 |
| `[ab]*a[ab]{12}c` (86 B, DFA capped) | 85.5 | 1.002 | 1.001 | 1.000 |
| `timeout\|refused\|unreachable` (UTF-8, no match) | 85.8 | 1.000 | 1.001 | 0.998 |
| `(?i)réinitialisée` (UTF-8) | 76.4 | 1.002 | 1.002 | 0.995 |
| `compile connection reset` | 15,556.8 | 0.999 | 1.008 | 0.997 |
| `compile (?i)CONNECTION (reset\|refused)` | 24,843.5 | 1.021 | 1.002 | 1.023 |
| `compile \b\d+ms\b` | 101,837.5 | 0.995 | 1.001 | 1.005 |

The programs these patterns compile to are the same on `A` and `B` (the `Prog` of each, compared
entry for entry), and the matcher's functions have the same sizes in both binaries (`is_match`
0xd89 bytes): only their addresses moved. `B`'s 8% on `conn \d+...` and 4–9% on the 5 ns route
cases are where the hot loops fell: with loops aligned to 64 bytes in both builds they are gone
(0.990–1.008), and `C`, which keeps the new code apart, is at 0.925–1.023 unaligned. A later
change elsewhere in the crate can move them again by as much.

## Per-task cost of the logical pool (M15-T04, 2026-12-10)

The pool alone, in the micro-benchmark added for the DEV-PLAN row: `crates/akio-pool/benches/handoff.rs`,
empty jobs (a zero-sized closure: no allocation, no handler), four pool threads, 200,000 jobs per
producer, on the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44) under `quiet.sh`,
akio `ba25c1f7` (main) plus the bench. Medians: 7 rounds for the numbers below, 9 alternating
rounds for the A/B (7 for its round trips), the host otherwise idle; the load average recorded
with every row, 0.48-1.63, is the bench's own threads. Setup, ranges, the raw rows
and what is not measured: [`bench/results/pool-2026-12-10/report.md`](../bench/results/pool-2026-12-10/report.md).

| Per task, main | 1 producer | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| Admission (`try_execute`) | 12.5 | 54.1 | 69.4 | 89.5 |
| Admission, `try_execute_batch` 8 jobs per call | 3.0 | 9.4 | 14.4 | 21.2 |
| Admission, `try_execute_batch` 64 jobs per call | 1.4 | 2.4 | 2.9 | 8.9 |
| Admission, `Pool::resume` | 12.0 | 48.6 | 55.7 | 79.4 |

| | ns per task |
|---|---:|
| Completion (`drain`, 4 threads) | 115.3 |
| Steady state (`flow`), 1 / 2 / 4 / 8 producers | 359.2 / 256.5 / 179.1 / 191.4 |
| Round trip, the thread looking for work | 598.5 |
| Round trip, the thread parked | 4,046 |

Admission alone is 12.5 ns — one lock, one push, the atomics around it — and grows to 89.5 ns
with eight submitters: the shared lock is what contention costs. Batching the hand-off reaches
3.0 and 1.4 ns per job (8 and 64 jobs per call) with one submitter and 21.2 / 8.9 with eight, so
that is the ceiling a caller with several jobs at hand can have today. The resume lane costs the
same as new work on the way in.

Completion is the expensive half: an empty job takes the queue's lock twice and touches the
completion counter, and four threads contend for the same lines, 115.3 ns per task. `perf` on
the producer-fed steady state puts 24.5% of its cycles in
`<std::sync::mutex::futex::Mutex>::lock_contended` and 21% in the kernel's futex wake paths.

That is what the row's `optimized` comes from: a thread that finds the backlog past 1,024 jobs
takes up to 8 under the same lock and runs them in turn (`DRAIN` / `DRAIN_BACKLOG` in
`akio-pool`), publishing the queue's length once per batch instead of once per job. Same-run A/B,
main (`b`) against the change (`n`), 9 alternating rounds:

| | `b` ns/task | `n` ns/task | `n/b` |
|---|---:|---:|---:|
| Completion, backlogged (`drain`) | 111.5 | 32.1 | **0.289** |
| Steady state, 8 producers | 191.0 | 153.4 | **0.786** |
| Steady state, 1 / 2 / 4 producers | 357.3 / 257.0 / 172.0 | 357.3 / 258.7 / 171.9 | 1.005 / 1.004 / 1.034 |
| Round trip, looking for work / parked | 609.7 / 4,113 | 603.1 / 4,088 | 0.990 / 0.993 |

The one row above the 3% bar is the four-producer steady state (1.034 by round; 0.999 on the
medians, 171.9 against 172.0 ns). Its per-round ratios run both ways (0.939-1.088), and the
control — `submit` at two producers, whose code the change does not touch — is 1.070 in the same
run, which is this bench's build-to-build spread at that point; the row is read as spread, and
whether the backlog reaches 1,024 at four producers is not instrumented.

Batching from four jobs on (the pool's allowance) instead of 1,024 was tried first and not kept:
on a contended host it gave `drain` 0.460 but the producer-fed steady state 1.230 at four
producers, so the batch is gated on a real backlog. Admission contention is not addressed; a
per-thread hand-off is not done. Not measured: h2c and coded file bodies through the pool, the
pool at other thread counts, `DRAIN` / `DRAIN_BACKLOG` above and below 8 / 1,024, the stand-in
threads of `akio::blocking`, the pressure watcher.


### Streamed bodies with linked backpressure (M15-T08, ADR-101, 2026-12-14)

Measured on the quiet benchmark host (`gpu51`, AMD Ryzen 7 7800X3D, Linux 7.0.0-44-generic) under
`quiet.sh run` (`fit-llm` stopped during the windows), 5 alternating rounds × 5 s per case.
Full report and raw data: [`bench/results/stream-bodies-2026-12-14/report.md`](../bench/results/stream-bodies-2026-12-14/report.md).

**ADR-101 regression A/B (`60547435e^` vs `60547435e`):**
- `client-bench` HTTP/1 whole-body (64 loops, 2 threads): 257,946 → 256,040 req/s (per-round median **0.991×**, 0.983–0.999×).
- `h2c` 64 × 16 streams (4 threads, CPUs 0–3): 4,094,358 → 4,092,688 req/s (**0.998×**, 0.980–1.015×); server CPU 1,117 → 1,103 ns/req (**0.980×**). No measurable regression from the extra `ClientConn` fields or the HTTP/2 lock-release `waiters.is_empty()` check.

**Proxy-style HTTP/1.1 relay (`stream-relay-bench`, 32 connections × 8 MiB, 64 KiB chunks, 4 proxy threads on CPUs 0–3, 256 KiB watermark):**

| Workload | Mode | Throughput | Proxy CPU | Peak RSS (`VmHWM`) |
|---|---|---:|---:|---:|
| Upload (`POST /upload`) | `whole` | 4,522.0 MiB/s | 823.7 µs/MiB | 683.1 MiB |
| | `stream-len` | **13,233.7 MiB/s** (2.93×) | **300.5 µs/MiB** (0.36×) | **14.1 MiB** (48× less) |
| | `stream-chunked` | 12,043.6 MiB/s (2.66×) | 328.1 µs/MiB (0.40×) | **7.8 MiB** (88× less) |
| Download (`GET /download`, sized) | `whole` | 5,931.9 MiB/s | 668.6 µs/MiB | 325.9 MiB |
| | `stream-len` | **11,945.7 MiB/s** (2.01×) | **334.6 µs/MiB** (0.50×) | **16.7 MiB** (19.5× less) |
| | `stream-chunked` | 11,012.7 MiB/s (1.86×) | 362.9 µs/MiB (0.54×) | **8.6 MiB** (37.9× less) |
| Slow-consumer download (2 MiB/s/conn) | `whole` | 63.1 MiB/s | 1,018.8 µs/MiB | 392.4 MiB |
| | `stream-len` | **63.8 MiB/s** | **420.8 µs/MiB** (0.41×) | **26.4 MiB** (14.9× less) |

**Optimization (`1ada1fc7`, zero-allocation streamed writes):** `perf` on the streamed download
proxy showed 8.9–9.1% of proxy cycles in `__memmove_avx512_unaligned_erms` and 6.9–7.6% in
`kernel_init_pages` from per-chunk `Vec` allocations in `BodyStream::write` and
`RequestBody::write` (`Chunked`). Added `ConnInner::send_slices` (`write_vectored` fast path,
pooled `akio_buf` fallback), `ResponseStream::write_slice`/`write_slices`, and stack-formatted
chunk headers (`chunk_size_buf`). Same-run A/B (`e6cb7e6f` before vs `1ada1fc7` after, 5 alternating
rounds):

| Case (32 conns × 8 MiB) | Throughput (before → after) | Ratio | Proxy CPU (before → after) | Peak RSS |
|---|---:|---:|---:|---:|
| `upload-stream-len` (control) | 13,058.5 → 13,270.8 MiB/s | 1.016× | 305.7 → 300.9 µs/MiB | 13.9 → 13.4 MiB |
| `upload-stream-chunked` | 12,116.2 → **12,650.3 MiB/s** | **1.041×** | 329.3 → **315.6 µs/MiB** (0.960×) | 7.9 → 12.7 MiB |
| `download-stream-len` | 11,887.0 → **12,553.0 MiB/s** | **1.056×** | 335.1 → **318.1 µs/MiB** (0.951×) | **16.6 → 8.3 MiB** |
| `download-stream-chunked` | 10,994.3 → **11,491.9 MiB/s** | **1.042×** | 362.0 → **347.1 µs/MiB** (0.957×) | 8.6 → 8.3 MiB |

## Client header/idle timeouts & cancel, server `on_gone`, live write timeout (ADR-108)

Measured 2026-12-14 on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, commit
`a06b07b4`) inside one `quiet.sh run` window, 5 alternating rounds × 3 s per variant, 0 failures
([`bench/results/adr108-2026-12-14/report.md`](../bench/results/adr108-2026-12-14/report.md)):

| Suite / case | Baseline | Variant | Ratio | Δ CPU / req |
|---|---|---|---:|---:|
| HTTP/1 client epoll 13 B (`c=64`) | `none`: 295,347 req/s | `hdr+idle`: 295,206 req/s | 1.000× | +3 ns |
| HTTP/1 client epoll 13 B (`c=64`) | `none`: 295,347 req/s | `hdr+idle+cancel`: 288,730 req/s | 0.978× | +157 ns |
| HTTP/1 client uring 13 B (`c=64`) | `none`: 316,318 req/s | `hdr+idle`: 312,483 req/s | 0.988× | +37 ns |
| HTTP/1 client uring 13 B (`c=64`) | `none`: 316,318 req/s | `hdr+idle+cancel`: 304,790 req/s | 0.964× | +129 ns |
| HTTP/1 client epoll 64 KiB (`c=32`) | `none`: 130,647 req/s | `hdr+idle`: 130,333 req/s | 0.998× | −66 ns |
| HTTP/1 pipelined epoll (`16×16`) | `plain`: 3,767,261 req/s | `write-timeout`: 3,758,418 req/s | 0.998× | +1 ns |
| HTTP/1 pipelined epoll (`16×16`) | `plain`: 3,767,261 req/s | `on-gone`: 3,240,070 req/s | 0.860× | +88 ns |
| HTTP/1 pipelined uring (`16×16`) | `plain`: 4,026,166 req/s | `write-timeout`: 4,007,107 req/s | 0.995× | +4 ns |
| HTTP/1 pipelined uring (`16×16`) | `plain`: 4,026,166 req/s | `on-gone`: 3,480,785 req/s | 0.865× | +83 ns |
| HTTP/1 streamed upload epoll 64 B | `buffered`: 233,040 req/s | `streamed` / `+on-gone`: 231,949 / 229,913 | 0.995× / 0.987× | −11 / +109 ns |
| HTTP/1 streamed upload epoll 64 KiB | `buffered`: 153,936 req/s | `streamed` / `+on-gone`: 161,496 / 170,951 | 1.049× / 1.111× | −965 / −1,168 ns |
| HTTP/2 `h2c` epoll (`c=64`) | `plain`: 329,900 req/s | `on-gone`: 329,641 req/s | 0.999× | −10 ns |
| HTTP/3 (`quic-bench h3`, `c=64`) | `plain`: 834,048 req/s | `on-gone`: 794,183 req/s | 0.952× | — |

`response_header_timeout` + `response_idle_timeout` (`deadline::Watch` store) and
`Live::set_write_timeout` (atomic load) have no measurable hot-path cost; `CancelToken` adds
~129–157 ns/req and `ctx.on_gone` adds ~83–88 ns/req on HTTP/1 pipelined (~4.8% on HTTP/3 when
enabled, avoided by the `Gones::any` atomic guard when unused). No hot-spot optimization was
needed.

### WebSocket frame parsing, masking and UTF-8 validation (M15-T14, 2026-12-14)

Measured on `gpu51` (AMD Ryzen 7 7800X3D, Linux `7.0.0-44-generic`, AVX2/SSSE3/SSE2) under
`quiet.sh run`, 5 alternating rounds (`before` `f1438441` vs `after` `cbf0536e`). Full report
(48 micro-bench cases + 5 end-to-end echo cases) and raw TSVs:
[`bench/results/ws-frame-2026-12-14/report.md`](../bench/results/ws-frame-2026-12-14/report.md).

**Changes (`akio-buf::scan::ws` + `akio-ws::protocol`, keeping `akio-ws` `#![forbid(unsafe_code)]`):**
AVX2 (`>= 256` B) / inline SSE2 masking & single-pass unmask into `Vec` spare capacity, fused
unmask + ASCII high-bit check (zero extra pass on masked ASCII text), Keiser-Lemire AVX2/SSSE3
multi-byte UTF-8 validation with 128 B ASCII fast-skip, `Utf8Buf` single-pass incremental UTF-8
assembly for fragmented text, and direct fast paths for medium (126–65,535 B) and Ping/Pong
control frames.

**Micro-benchmark highlights (`ws-frame-bench micro`, CPU 2, median ns/op and median per-round speedup):**

| Group | Case | `before` (ns/op) | `after` (ns/op) | Speedup | `after` (MiB/s) |
|---|---|---:|---:|---:|---:|
| Frame parse | `parse_srv_bin_1k` / `16k` | 21.20 / 234.49 | 13.30 / 173.49 | **1.59× / 1.40×** | 73,427 / 90,062 |
| Frame parse | `parse_cli_bin_64` / `1k` | 5.51 / 5.75 | 3.66 / 4.02 | **1.50× / 1.43×** | 16,668 / 243,138 |
| Frame parse | `parse_srv_frag_8x1k` | 385.25 | 275.18 | **1.40×** | 28,390 |
| Frame parse | `parse_srv_ctrl_ping_16b` | 24.38 | 7.04 | **3.47×** | 2,168 |
| Masking | `mask_enc_4k` / `64k` / `256k` | 146.2 / 2,263 / 60,462 | 45.5 / 938 / 3,875 | **3.21× / 2.41× / 15.61×** | 85,826 / 66,603 / 64,520 |
| Masking | `mask_enc_unaligned_off1_4k` | 101.80 | 59.32 | **1.72×** | 65,847 |
| Masking | `mask_dec_split_pos_4k` | 255.03 | 195.05 | **1.31×** | 20,027 |
| UTF-8 (ASCII) | `utf8_cli_ascii_1k` / `16k` / `64k` | 26.27 / 249.0 / 1,011 | 12.96 / 93.38 / 440.1 | **2.03× / 2.66× / 2.30×** | 75,359 / 167,324 / 142,014 |
| UTF-8 (ASCII) | `utf8_srv_ascii_batch64_64b` | 7.66 | 5.12 | **1.50×** | 11,923 |
| UTF-8 (ASCII) | `utf8_srv_ascii_1k` / `16k` / `64k` | 37.99 / 452.8 / 2,040 | 14.12 / 173.7 / 889.1 | **2.70× / 2.64× / 2.29×** | 69,175 / 89,969 / 70,294 |
| UTF-8 (multi) | `utf8_cli_multibyte_1k` / `16k` / `64k` | 440.2 / 6,939 / 26,857 | 52.39 / 695.6 / 2,781 | **8.39× / 9.95× / 9.71×** | 18,641 / 22,461 / 22,477 |
| UTF-8 (multi) | `utf8_srv_multibyte_1k` / `16k` / `64k` | 475.3 / 7,324 / 29,326 | 61.98 / 825.6 / 3,633 | **7.72× / 8.87× / 8.08×** | 15,757 / 18,926 / 17,203 |
| UTF-8 (mixed) | `utf8_cli_mixed_4k` | 688.39 | 169.26 | **4.06×** | 23,078 |
| UTF-8 (frag) | `utf8_srv_frag_ascii_8x4k` / `multibyte_split` | 2,185 / 7,180 | 661.0 / 785.4 | **3.31× / 9.18×** | 47,276 / 9,947 |

**End-to-end loopback WebSocket echo sanity (64 conns, 4 server threads CPUs 0–3, 4 client threads CPUs 4–7,12–15, 5 alternating rounds × 4 s):**

| Case | Backend | `before` (msg/s) | `after` (msg/s) | Ratio (min–max) | Server CPU (before → after) |
|---|---|---:|---:|---:|---:|
| `echo_text_64b_p16_epoll` | epoll | 10,580,429 | 10,618,136 | 0.978× (0.935–1.012×) | 0.357 → 0.355 µs/msg (0.997×) |
| `echo_text_64b_p16_uring` | io_uring | 10,984,860 | 10,812,488 | 0.993× (0.892–1.057×) | 0.338 → 0.338 µs/msg (0.990×) |
| `echo_text_4k_p4_epoll` | epoll | 1,941,550 | **2,041,859** | **1.046×** (1.034–1.108×) | 1.938 → **1.840 µs/msg** (0.951×) |
| `echo_utf8_4k_p4_epoll` | epoll | 1,083,167 | **1,827,301** | **1.685×** (1.658–1.845×) | 3.439 → **2.063 µs/msg** (0.600×) |
| `echo_bin_16k_p4_epoll` | epoll | 635,414 | 647,541 | 1.011× (0.970–1.102×) | 5.473 → 5.354 µs/msg (0.978×) |

## WebAssembly plugins (M15-T11, ADR-125, same-run A/B, 2026-12-14)

Follow-up to W5 (2026-11-26) covering the Proxy-Wasm Go SDK `http_routing` guest (canary route with
`proxy_on_memory_allocate` re-entry and pass-through), saturated `InstancePool` (`pool-busy`, 8 in
flight), module decode/validate/translate + instantiation (`load-*`) on the three committed guests,
and the three open interpreter cuts from W5 (`0de5cdd2` + `a8774b95`): zero `Arc` clones per host
call / guest entry (`StoreInner` + `CallCtx`/`HostCall`), fall-through `Fuel` hoisting & compaction
(`optimize_code`), Go resume `br_table` direct threading + dead `Const32` elimination, and a
single-byte LEB128 fast path.

Measured on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, CPUs 2–3) under
`quiet.sh run`, 5 alternating rounds × 2 s (`before`: `25616c01`, `after`: `a8774b95`, 150/150 rows,
0 failures). Full report and raw data:
[`bench/results/wasm-2026-12-14/report.md`](../bench/results/wasm-2026-12-14/report.md).

| Case | `before` (`25616c01`) | `after` (`a8774b95`) | `after / before` | Per-round range |
|---|---:|---:|---:|---|
| `headers` (fit Go guest, 4.35 MiB) | 5,186 ns | **4,667 ns** | **0.900×** (−10.0%) | 0.874–0.938 |
| `pw-route` (Proxy-Wasm `http_routing`, canary) | 20,353 ns | **17,193 ns** | **0.845×** (−15.5%) | 0.824–0.865 |
| `pw-pass` (Proxy-Wasm `http_routing`, pass-through) | 12,989 ns | **10,420 ns** | **0.802×** (−19.8%) | 0.765–0.856 |
| `entry` (export returning constant) | 75.0 ns | **75.0 ns** | **1.000×** | 1.000–1.014 |
| `loop` (12,001 instructions) | 6,070 ns | **5,549 ns** | **0.914×** (−8.6%) | 0.829–0.960 |
| `host` (1,000 typed host calls + loop) | 23,234 ns | **22,371 ns** | **0.963×** (−3.7%) | 0.951–0.984 |
| `host-per-call` (`(host − loop) / 1000`) | 17.2 ns | **16.8 ns** | **0.977×** (−2.3%) | 0.971–1.024 |
| `pool` (`headers`, idle wake-up) | 11,883 ns | **11,188 ns** | **0.942×** (−5.8%) | 0.934–0.958 |
| `pool-busy` (`headers`, 8 in flight) | 6,220 ns | **5,688 ns** | **0.914×** (−8.6%) | 0.883–0.937 |
| `load-mod-headers` (`Module::new`, 4.35 MiB) | 38.79 ms (112.2 MiB/s) | 42.13 ms (103.3 MiB/s) | 1.086× (+8.6%) | 1.081–1.088 |
| `load-inst-headers` (`instantiate` + `_initialize`) | 3.24 ms | **3.05 ms** | **0.943×** (−5.7%) | 0.939–0.955 |
| `load-mod-routing` (`Module::new`, 2.76 MiB) | 23.32 ms (118.4 MiB/s) | 25.48 ms (108.4 MiB/s) | 1.093× (+9.3%) | 1.084–1.097 |
| `load-inst-routing` (`instantiate` + `_initialize`) | 1.62 ms | **1.41 ms** | **0.871×** (−12.9%) | 0.841–0.907 |
| `load-mod-sync` (`Module::new`, 0.16 MiB) | 1.77 ms (89.9 MiB/s) | 1.89 ms (84.6 MiB/s) | 1.063× (+6.3%) | 1.060–1.069 |
| `load-inst-sync` (`instantiate` + `_initialize`) | 15.27 µs | **15.13 µs** | **0.991×** (−0.9%) | 0.977–1.021 |

`headers` is now **1.33×** wazero's compiler (3,520 ns, W5) — closing **79.4%** of the pre-W5 gap
(9,089 → 4,667 ns) — and **8.9× faster** than wazero's interpreter (41,700 ns). Proxy-Wasm
`http_routing` drops by **−15.5% to −19.8%** per request, and saturated `InstancePool` hand-off
(`pool-busy − headers`) is ~1.02 µs vs ~6.52 µs when waking an idle worker (`pool − headers`). The
post-translation `optimize_code` pass adds +6.3–9.3% (+0.11–3.34 ms) to one-time `Module::new`
while speeding up every instance's `_initialize` (−5.7% to −12.9% on the Go guests) and every guest
call.

## gRPC server against tonic and grpc-go (M15-T15, 2026-12-14)

Measured 2026-12-14 on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, Rust
1.100.0, Go 1.27.4, commit `6e2078ba`) inside one `quiet.sh run` window (server on CPUs `0–3` with
4 threads / `GOMAXPROCS=4`, external `grpc-bench client` on CPUs `4–7,12–15` with 8 threads, CPUs
`8–11` idle, 16 HTTP/2 connections × 64 concurrent unary streams, 1 s warm-up + 4 s timed, 5 rounds
with rotated server order and fresh server per run, 0 failed calls across all 80 runs; full report
and raw data: [`bench/results/grpc-2026-12-14/report.md`](../bench/results/grpc-2026-12-14/report.md)):

All servers serve the identical `bench.Echo` service (`EchoMessage { uint64 id; int64 timestamp;
string tag; bytes payload; }`, sized to exact `64 B` or `4096 B` protobuf wire length): `pb`
(`/bench.Echo/Unary`) decodes the protobuf message, increments `id`, and encodes the reply
(`akio-protobuf`, `tonic 0.14.10` + `prost 0.14.6`, or `google.golang.org/grpc v1.85.0` +
`google.golang.org/protobuf v1.36.12`); `raw` (`/bench.Echo/Raw`) echoes raw bytes without protobuf
decode/encode. Server CPU per call is sampled from `/proc/<server_pid>/stat` over the 4 s window.

| Case | akio-epoll | akio-uring | tonic (prost) | grpc-go | akio-epoll / tonic | akio-epoll / grpc-go |
|---|---:|---:|---:|---:|---:|---:|
| `pb 64B` (calls/s) | **786,676** (±0.2%) | **787,134** (±0.4%) | 584,320 (±0.8%) | 346,680 (±1.3%) | **1.35×** | **2.27×** |
| `raw 64B` (calls/s) | **787,241** (±0.3%) | **783,727** (±0.4%) | 592,982 (±1.3%) | 363,467 (±0.5%) | **1.33×** | **2.17×** |
| `pb 4096B` (calls/s) | **385,621** (±0.5%) | **379,942** (±0.3%) | 298,467 (±2.8%) | 256,899 (±9.1%) | **1.29×** | **1.50×** |
| `raw 4096B` (calls/s) | **384,808** (±0.4%) | **380,220** (±0.5%) | 307,058 (±2.5%) | 268,744 (±1.0%) | **1.25×** | **1.43×** |
| `pb 64B` server CPU (ns/call) | **4,108** (±3.3%) | **4,211** (±3.5%) | 6,619 (±0.7%) | 10,109 (±0.2%) | **0.62×** | **0.41×** |
| `raw 64B` server CPU (ns/call) | **3,948** (±3.7%) | **4,222** (±3.5%) | 6,501 (±0.9%) | 9,609 (±0.2%) | **0.61×** | **0.41×** |
| `pb 4096B` server CPU (ns/call) | **7,086** (±7.3%) | **7,364** (±1.6%) | 13,247 (±2.9%) | 13,856 (±2.2%) | **0.53×** | **0.51×** |
| `raw 4096B` server CPU (ns/call) | **7,328** (±3.1%) | **7,067** (±7.2%) | 12,896 (±2.5%) | 13,258 (±0.2%) | **0.57×** | **0.55×** |

- `akio-grpc` leads both references in every case: **1.29–1.35× `tonic`** and **1.50–2.27× `grpc-go`**
  on `pb` calls/s while spending only **0.53–0.62× `tonic`** and **0.41–0.51× `grpc-go`** server CPU
  per call. `tonic` saturates all 4 server cores (3.85–3.96 CPU-s/s) while `akio` uses only
  2.69–3.31 CPU-s/s (limited by the 8-thread client driver, so `akio` throughput is a lower bound).
- On the full gRPC path, `akio-protobuf` decode+encode (`pb` vs `raw`) adds only ~160 ns/call at
  64 B and is within round-to-round noise at 4096 B (compared with +118 / +351 ns/call for `prost`
  in `tonic` and +500 / +598 ns/call for `google.golang.org/protobuf` in `grpc-go`). No crate
  hot-spot optimization was needed.
- Not measured: gRPC over TLS, gzip compression, streaming RPCs, deadlines (`grpc-timeout`),
  client-side comparison (`GrpcClient` vs tonic/grpc-go clients), and latency percentiles.

## Protobuf runtime optimization (M15-T16, same-run A/B, 2026-12-15)

Measured 2026-12-15 on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, Rust
1.100.0) inside one `quiet.sh run` window (`main` `122bfb34` vs `162ff054`, 5 alternating rounds,
zero `unsafe`, 0 failed calls / 0 `FAILED` rows across all 270 TSV rows; full report and raw data:
[`bench/results/protobuf-2026-12-15/report.md`](../bench/results/protobuf-2026-12-15/report.md)).

Changes in `akio-protobuf`, `akio-protobuf-build`, and `akio-grpc`: inline 1..8-byte branchless
SWAR varint decoding in `Reader::read_varint`, 1/2-byte tag fast paths (`put_tag`, `read_tag`),
`#[inline(always)]` `put_int32` / `Int32::encode` with single 10-byte negative write, single-pass
`encode_packed` (`1..127` 1-byte placeholder, `128..16,383` 2-byte placeholder) and SWAR
`count_varints` pre-sizing in `merge_repeated`, direct-allocation `StringCodec`/`BytesCodec` merge
on empty destinations, canonical key-then-value fast path in `merge_map`, `#[inline]` + specialized
`merge_from` for small generated messages (`<= 6` fields), and single-buffer gRPC protobuf framing
in `Sink::send_message` / `ClientSink::send_message`.

`pb-bench` on CPU 2 (ns/op, lower is better, median of 5 alternating rounds; `prost 0.13` timed in
the same `after` process):

| Shape | Size | Encode `before` | Encode `after` | Encode `a/b` | Encode `after/prost` | Decode `before` | Decode `after` | Decode `a/b` | Decode `after/prost` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `point` (2 varints) | 17 B | 11.58 | **6.89** | **0.595×** (−40.5%) | **0.351×** | 17.85 | **9.66** | **0.541×** (−45.9%) | **0.818×** |
| `feature` (string + msg) | 79 B | 18.38 | **12.37** | **0.673×** (−32.7%) | **0.458×** | 45.38 | **34.13** | **0.752×** (−24.8%) | **0.734×** |
| `all_types` (full mix) | 602 B | 309.33 | **265.93** | **0.860×** (−14.0%) | **0.514×** | 1,470.22 | **1,225.31** | **0.833×** (−16.7%) | **0.752×** |
| `echo_64` (gRPC) | 64 B | 11.39 | **11.56** | 1.015× (+1.5%) | **0.662×** | 55.66 | **37.52** | **0.674×** (−32.6%) | **0.531×** |
| `echo_4096` (gRPC) | 4096 B | 88.73 | **91.61** | 1.032× (+3.2%) | 1.735× ¹ | 157.08 | **127.65** | **0.813×** (−18.7%) | **0.134×** |
| `packed_int32_256` | 1178 B | 873.82 | **542.36** | **0.621×** (−37.9%) | **0.358×** | 838.45 | **623.83** | **0.744×** (−25.6%) | **0.811×** |
| `packed_double_64` | 515 B | 44.56 | **44.33** | 0.995× (−0.5%) | **0.990×** | 61.57 | **59.72** | **0.970×** (−3.0%) | **0.375×** |

¹ On `echo_4096` encode (a 4,072-byte `Vec::extend_from_slice`), `prost` ranged from `51.37` to
`192.06 ns` (`±133.3%`, median `52.79 ns`) due to 4 KiB heap alignment relative to `buf`, while
`akio` stayed steady at `88.94–93.09 ns`.

- **All 7/7 decode shapes beat `prost 0.13`** (`0.134–0.818×` of `prost`'s time), flipping both
  previous trailing cases: `point` decode (`17.85 → 9.66 ns` vs `prost` `11.81 ns`) and
  `packed_int32_256` decode (`838.45 → 623.83 ns` vs `prost` `768.84 ns`).
- **gRPC protobuf path (`grpc-bench`, epoll, 4 srv / 8 cli, 16 × 64 streams, 5 rounds × 3 s)**:
  throughput stays client-bound (`pb 64B` `784,660 → 785,052 calls/s`, `1.000×`; `pb 4096B`
  `386,237 → 383,424 calls/s`, `0.993×`; `raw 64B` control `786,612 → 784,708 calls/s`), while
  `pb 64B` server CPU drops `4,341 → 4,226 ns/call` (**0.974×**, −115 ns/call), down to the level
  of `raw 64B` (`4,291 ns/call`). `pb 4096B` server CPU (`7,359 → 7,728 ns/call`, per-round
  `0.896–1.148×`) is within `/proc` tick sampling spread.
- Not measured: JSON/text codecs, dynamic reflection, and `akio-protobuf-build` code-generation time.

## arpc server against Go arpc (M15-T17, 2026-12-14)

Measured 2026-12-14 on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, Rust
1.100.0, Go 1.27.4, commit `fd2c5c92`) inside one `quiet.sh run` window (server on CPUs `0–3` with
4 threads / `GOMAXPROCS=4`, external `arpc-bench client` on CPUs `4–7,12–15` with 8 threads, CPUs
`8–11` idle, 16 TCP connections, 1 s warm-up + 4 s timed, 5 rounds with rotated server order and
fresh server per run, 0 failed calls across all 60 runs; full report and raw data:
[`bench/results/arpc-2026-12-15/report.md`](../bench/results/arpc-2026-12-15/report.md)):

All servers serve `/echo` on the identical arpc wire format: `akio-epoll` / `akio-uring`
(`crates/akio-arpc/examples/arpc-bench.rs`, inline handler), `arpc-go`
(`tools/bench-ref/arpc-go-ref`, `github.com/lesismal/arpc v1.2.18` tuned apples-to-apples with
`SetAsyncResponse(false)`, `EnablePool(true)`, 64 KiB recv buffer, `SetAsyncWritev(true)`,
`TCP_NODELAY`), and `arpc-go-default` (stock `arpc.NewServer()` defaults). Server CPU per call is
sampled from `/proc/<server_pid>/stat` over the 4 s window.

| Case | akio-epoll | akio-uring | arpc-go (tuned) | arpc-go-default | akio-epoll / arpc-go | akio-epoll / default |
|---|---:|---:|---:|---:|---:|---:|
| `64B d=64` (calls/s) | **17,220,598** (±1.2%) | 15,818,586 (±3.1%) | 8,816,333 (±4.1%) | 1,334,016 (±0.9%) | **1.95×** | **12.91×** |
| `4096B d=64` (calls/s) | **3,150,128** (±0.9%) | 2,002,604 (±10.1%) | 2,132,299 (±8.3%) | 253,814 (±7.1%) | **1.48×** | **12.41×** |
| `64B d=1` (calls/s) | 692,747 (±2.1%) | **715,484** (±1.9%) | 433,993 (±0.5%) | 418,422 (±1.0%) | **1.60×** (`uring`: **1.65×**) | **1.66×** (`uring`: **1.71×**) |
| `64B d=64` server CPU (ns/call) | **228** (±0.7%) | 230 (±1.7%) | 412 (±1.9%) | 2,668 (±0.4%) | **0.55×** | **0.09×** |
| `4096B d=64` server CPU (ns/call) | **1,269** (±0.9%) | 1,997 (±12.1%) | 1,577 (±0.2%) | 11,891 (±0.5%) | **0.80×** | **0.11×** |
| `64B d=1` server CPU (ns/call) | 5,770 (±1.5%) | **5,465** (±1.1%) | 7,380 (±0.1%) | 7,685 (±0.9%) | **0.78×** (`uring`: **0.74×**) | **0.75×** (`uring`: **0.71×**) |

- `akio-arpc` leads tuned `arpc-go` across every case: **1.95×** at `64B d=64` (17.22M vs 8.82M
  calls/s, **0.55×** server CPU), **1.48×** at `4096B d=64` (3.15M vs 2.13M, **0.80×** CPU), and
  **1.60–1.65×** on unpipelined `64B d=1` ping-pong (693k–715k vs 434k, **0.74–0.78×** CPU); on
  pipelined load it is **12.4–12.9×** stock `arpc-go-default`.
- On `4096B d=64`, `akio-uring` trails `akio-epoll` (2.00M vs 3.15M calls/s, 1,997 vs 1,269 ns/call)
  because 4,117-byte frames exceed `RING_COALESCE` (1,024 B) and submit individually on the ring
  rather than coalescing, whereas `epoll` drains queued replies via `writev`.
- Not measured: coders (`Gzip`, `Appender`), middleware, `handlers_on_logical_pool`, streams,
  broadcast, client-side comparison against Go `arpc` client, TLS, and latency percentiles.

## SOCKS5 TCP & UDP ASSOCIATE userspace relay (M15-T18, 2026-12-14)

Same-run A/B of the `akio-socks` userspace relay optimizations (`66b8b471` vs `main` `122bfb34`):
single-lock `ConnInner::send_and_queued` in `Relay::forward`, cached `Relay` on `SocksSession` and
HTTP/1.1 `Tunnel` (eliminating per-chunk `Slot` mutex + `Arc` clone/drop + `OnceLock` load),
`up_fast` on H2/H3 `StreamSide`, zero-allocation SOCKS5 handshake/reply & single-IP dial, and a
lock-free/zero-allocation UDP ASSOCIATE hot path (`OnceLock` client address, `AtomicBool` idle
activity flag replacing per-datagram `clock_gettime`, generation-guarded per-peer destination/filter
caches, pre-encoded reusable `tx_buf`, zero-allocation `DestRef`/`ResolvedCache`, and allocation-free
fragmentation + client TX buffer reuse).

Measured 2026-12-14 on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, AMD Ryzen 7 7800X3D, Rust
1.100.0) inside one `/root/akio-bench/quiet.sh run` window (`socks-bench`, proxy pinned to CPUs
`0–3` with siblings `8–11` idle, shared `akio` upstream + load driver on CPUs `4–7,12–15`, 5
alternating rounds × 3 s after 0.5 s warm-up, 180/180 rows, 0 `FAILED`, 0 UDP drops; full report
and raw data: [`bench/results/socks-2026-12-15/report.md`](../bench/results/socks-2026-12-15/report.md)):

| Workload | Metric | `before` (`122bfb34`) | `after` (`66b8b471`) | `after / before` | Per-round range |
|---|---|---:|---:|---:|---|
| `tcp_bulk_64k_epoll` (8 conns, 64 KiB) | MiB/s | 14,178.7 (±1.1%) | **14,330.9** (±1.0%) | **1.011×** (+1.1%) | 0.992–1.020 |
| | proxy CPU (µs/MiB) | 282.10 (±1.1%) | **278.88** (±1.0%) | **0.989×** (−1.1%) | 0.980–1.008 |
| `tcp_bulk_64k_uring` (8 conns, 64 KiB) | MiB/s | 6,815.4 (±23.1%) | 6,680.1 (±16.2%) | 0.980× (−2.0%) | 0.911–1.316 |
| | proxy CPU (µs/MiB) | 573.91 (±3.7%) | 598.77 (±13.9%) | 1.043× (+4.3%) | 0.899–1.098 |
| `tcp_echo_64b_p1_epoll` (32 conns, 64 B `p1`) | msgs/s | 330,350 (±2.4%) | **331,050** (±3.9%) | **1.002×** (+0.2%) | 0.952–1.030 |
| | proxy CPU (µs/msg) | 11.89 (±2.4%) | **11.86** (±3.4%) | **0.998×** (−0.2%) | 0.971–1.044 |
| `tcp_echo_64b_p16_epoll` (32 conns, 64 B `p16`) | msgs/s | 1,223,493 (±9.9%) | 1,221,475 (±0.5%) | 0.998× (−0.2%) | 0.996–1.113 |
| | proxy CPU (µs/msg) | 3.19 (±11.6%) | **3.19** (±0.4%) | **1.000×** | 0.892–1.003 |
| `tcp_echo_1k_p8_epoll` (32 conns, 1 KiB `p8`) | msgs/s | 987,625 (±0.8%) | 985,393 (±0.5%) | 0.998× (−0.2%) | 0.994–1.011 |
| | proxy CPU (µs/msg) | 4.02 (±0.8%) | 4.03 (±0.6%) | 1.003× (+0.3%) | 0.989–1.008 |
| `tcp_echo_64b_p16_uring` (32 conns, 64 B `p16`) | msgs/s | 1,200,310 (±0.1%) | 1,199,058 (±0.4%) | 0.999× (−0.1%) | 0.997–1.002 |
| | proxy CPU (µs/msg) | 3.08 (±0.7%) | 3.09 (±0.9%) | 1.002× (+0.2%) | 0.998–1.003 |
| `udp_echo_64b_ip` (16 assocs, 64 B IPv4 `p1`) | rt/s | 341,740 (±0.9%) | **345,915** (±1.3%) | **1.012×** (+1.2%) | 0.999–1.024 |
| | proxy CPU (µs/rt) | 11.63 (±0.3%) | **11.51** (±1.1%) | **0.989×** (−1.1%) | 0.978–0.999 |
| `udp_echo_1k_ip` (16 assocs, 1 KiB IPv4 `p4`) | rt/s | 428,166 (±13.8%) | **441,027** (±24.1%) | **1.030×** (+3.0%) | 0.781–1.196 |
| | proxy CPU (µs/rt) | 9.33 (±0.9%) | **9.05** (±1.4%) | **0.970×** (−3.0%) | 0.955–0.980 |
| `udp_echo_64b_domain` (16 assocs, 64 B `ATYP=3`) | rt/s | 338,341 (±1.2%) | **344,962** (±1.5%) | **1.020×** (+2.0%) | 1.005–1.040 |
| | proxy CPU (µs/rt) | 11.75 (±0.5%) | **11.47** (±0.9%) | **0.976×** (−2.4%) | 0.969–0.985 |

- Every UDP ASSOCIATE case improved in all 5/5 rounds on proxy CPU (**−1.1% to −3.0%**, +1.2% to
  +3.0% throughput, up to **441k round trips/s = 882k relayed datagrams/s** with 0 drops); the
  remaining ~9.0–11.5 µs/rt is dominated by kernel loopback UDP and unbatched per-datagram
  `UdpBinding::send_to` syscalls.
- Userspace TCP bulk (`epoll`, 4 cores) reaches **14,331 MiB/s (120.2 Gbit/s)** at **278.88 µs/MiB**
  (+1.1% throughput / −1.1% proxy CPU); TCP echo stays at the kernel syscall ceiling (**1.20–1.22M
  msgs/s** at **3.09–3.19 µs/msg**, ~1.55–1.60 µs/hop). For higher bulk TCP throughput, `ProxyConfig::sockmap`
  provides the 2× kernel splice fast path.

## DTLS records and handshakes against OpenSSL and pion (M15-T21, 2026-12-15)

`akio-dtls` measured in memory against **OpenSSL 4.1.0** (tag `openssl-4.1.0`, built from source
on the host; the distro 3.0.13 has no `BIO_s_dgram_mem`) and **pion/dtls v3.1.15** (Go 1.27.4),
one process, no sockets, one OS thread at a time (pion's client and server run as goroutines with
`GOMAXPROCS(1)`), no HelloVerifyRequest in any of the three, 7 rounds on the benchmark host
(Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44) under `quiet.sh`, akio `122bfb34`. akio's own
`dtls-bench` / `dtls-hs-bench` examples, [tools/openssl-bench.c](../bench/results/dtls-2026-12-15/tools/openssl-bench.c)
(two SSL objects on a pair of `BIO_s_dgram_mem` BIOs) and
[tools/pion-bench](../bench/results/dtls-2026-12-15/tools/pion-bench) (datagrams through
channels); every tool's jobs rotate each round; medians and ranges in the report
([report.md](../bench/results/dtls-2026-12-15/report.md)). The load average recorded with every
row was 0.15-0.44 (idle host).

| Handshakes per second | akio | OpenSSL | pion | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|
| DTLS 1.2 full (ECDSA P-256, ECDHE) | 5,012 | 3,441 | 2,659 | **1.46** | **1.89** |
| DTLS 1.3 full | 4,744 | 2,044 | – | **2.32** | – |
| DTLS 1.3 resumed | 8,735 | – | – | – | – |

| Records per second | payload | akio | OpenSSL | pion | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|---:|
| DTLS 1.2 AES-128-GCM | 1024 | 2,287,405 | 1,164,489 | 298,636 | **1.99** | **7.66** |
| DTLS 1.2 ChaCha20-Poly1305 | 1024 | 1,067,420 | 790,883 | 247,101 | **1.35** | **4.32** |
| DTLS 1.3 AES-128-GCM | 64 | 3,706,240 | 1,297,924 | – | **2.89** | – |
| DTLS 1.3 AES-128-GCM | 1024 | 2,117,728 | 967,588 | – | **2.19** | – |
| DTLS 1.3 ChaCha20-Poly1305 | 64 | 1,883,834 | – | – | – | – |
| DTLS 1.3 ChaCha20-Poly1305 | 1024 | 889,370 | 567,904 | – | **1.57** | – |

akio is ahead of both references in every measured case: 1.35-1.99x OpenSSL's DTLS 1.2 records
and 1.57-2.89x its DTLS 1.3 records, 1.46x / 2.32x its handshakes, 4.3-7.7x pion's records and
1.89x its handshake. pion/dtls v3 has no DTLS 1.3, so the 1.3 rows are akio against OpenSSL only;
OpenSSL 4.1 did not resume from `SSL_set_session` in the harness, so resumption has no reference.
Not measured: the loopback UDP path (all in memory), DTLS 1.2 64 B records, OpenSSL's DTLS 1.3
ChaCha20 at 64 B, other handshake shapes (RSA/Ed25519, P-256/P-384 groups, mutual auth, PSK,
CIDs, KeyUpdate).

## SCTP data channels against usrsctp (M15-T23, 2026-12-16)

`akio-sctp` measured in memory against **usrsctp** (`c8aebc9`, CMake Release,
`-Dsctp_build_programs=ON`), one process, one OS thread, no sockets, 7 alternating rounds on the
benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44) under `quiet.sh`, akio `0454942a`.
akio's `examples/sctp_bench.rs` unchanged, run as `sctp_bench 200 data`; usrsctp through
[tools/usrsctp-bench.c](../bench/results/sctp-2026-12-16/tools/usrsctp-bench.c) on `AF_CONN`
addresses (`conn_output` → `usrsctp_conninput`, `usrsctp_init_nothreads`, timers by
`usrsctp_handle_timers`, non-blocking `usrsctp_sendv` / `usrsctp_recvv`). Both sides send DATA
chunks (no I-DATA); usrsctp does not negotiate zero checksum and computes CRC-32c per packet,
akio negotiates zero checksum (RFC 9653) by default. MB/s of delivered payload; medians and
ranges in the report ([report.md](../bench/results/sctp-2026-12-16/report.md)); the load average
recorded with every row was 0.08-0.22 (idle host).

| Scenario | akio MB/s | usrsctp MB/s | akio / usrsctp |
|---|---:|---:|---:|
| 1 channel, 64 KiB ordered | 3,892 | 649.7 | **5.98** |
| 1 channel, 1 KiB ordered | 3,649 | 515.5 | **7.07** |
| 1 unordered, 16 KiB | 3,885 | 620.0 | **6.22** |
| 4 channels, 64 KiB ordered | 2,519 | 647.5 | **3.88** |

akio is 3.9-7.1x faster than usrsctp in every scenario (both in memory and single-threaded: the
difference is the stack — sans-io, no mbufs, zero checksum, against usrsctp's mbuf/socket layer
and CRC-32c per datagram). usrsctp: ~650 MB/s at 64 KiB and at four channels, 620 at unordered
16 KiB, 516 at 1 KiB. akio's four-channel case is its slowest (per-channel round robin); its
default for WebRTC data channels is I-DATA, 1.1-1.3x over DATA (ADR-037). Not measured: the
transport path (loopback UDP / DTLS), usrsctp with I-DATA, zero checksum, loss or partial
reliability, other sizes and channel counts, CPU per byte.

## Media server (RTMP, RTSP, HLS, hub) against mediamtx (M15-T25, 2026-12-16)

`akio-media`'s server (`examples/media-bench-server.rs`: one hub with RTMP, RTSP over TCP and
HTTP/HLS) against **mediamtx v1.22.1** (the native Go binary), the same ffmpeg 6.1.1 publisher
(one 1920x1080 25 fps H.264 12 Mbit/s + AAC stream, `-c copy -re`, no transcoding) and the same
ffmpeg readers, 5 alternating rounds on the benchmark host under `quiet.sh`, akio `acfc5001`.
Server CPU from `/proc/<pid>/stat` (10 ms ticks) over 8 s, 3 s (5 s HLS) after the readers
start; delivered bytes from the readers' files; a fresh server per scenario; the load average
recorded with every row was 0.0-0.2.

| Scenario | readers | akio CPU ms / 8 s | mediamtx CPU ms / 8 s | akio / mediamtx, CPU | akio / mediamtx, per byte | akio µs/MB | mediamtx µs/MB |
|---|---:|---:|---:|---:|---:|---:|---:|
| RTMP | 1 | 50 | 110 | 0.455 | **0.455** | 4,146 | 9,122 |
| RTMP (hub fan-out) | 8 | 110 | 460 | 0.239 | **0.239** | 1,140 | 4,768 |
| RTSP/TCP | 1 | 110 | 170 | 0.647 | **0.633** | 9,122 | 14,411 |
| RTSP/TCP | 4 | 270 | 420 | 0.643 | **0.629** | 5,598 | 8,901 |
| HLS | 1 | 70 | 140 | 0.467 | **0.477** | 5,805 | 11,363 |

akio uses 0.24-0.63x mediamtx's server CPU per delivered byte (0.24-0.65x on CPU-ms alone;
1.506 MB/s per reader = 12.05 Mbit/s; eight readers deliver 12.04 MB/s on both; the RTSP readers
write the video track with the data muxer because akio's RTSP PLAY gives ffmpeg no PTS). The
delivered bytes are the same for RTMP at one and eight readers and differ by up to ~2.2% for
RTSP and HLS (12,058,624 vs 11,796,480 per RTSP reader, 48,234,496 vs 47,185,920 for four,
12,058,624 vs 12,320,768 for HLS), which is why the CPU-ms and per-byte ratios differ a little;
the table lists both. The gap widens with the fan-out (one to eight readers: akio 50 to 110 ms,
mediamtx 110 to 460 ms). Both servers were
given HLS segments of 2 s and parts of 500 ms. Not measured: RTSP over UDP (TCP for both),
latency and player startup, HLS segment counts, other publishers/codecs/bitrates, more than 8
readers, SRT and WebRTC (not this row); SRS not used (mediamtx is the reference). Report:
`bench/results/media-2026-12-16/report.md`.

## BitTorrent client against libtorrent (M15-T26, 2026-12-16)

`akio-bittorrent`'s client (`bt-interop seed/leech`, file storage) against **libtorrent 2.0.10**
(Ubuntu 24.04 `python3-libtorrent`, `lt-bench.py`), one loopback swarm, same torrent, same kind
of storage: one 1 GiB file, v1, 256 KiB pieces, data in `/dev/shm` (the two seeder dirs
hard-link the same file, a fresh leecher dir per run), TCP only (no uTP), encryption disabled,
no DHT/LSD/tracker, one directly-added peer, both pinned to CPUs 2-9, on the benchmark host
(Ryzen 7 7800X3D, Linux 7.0.0-44) under `quiet.sh`, two quiet windows of 7 rounds each, pair
order rotated by round; `fit-llm` inactive in every round, load 1.10-2.42. MiB/s as the leecher
prints it (`add_torrent` to complete, piece hashing included); medians and ranges in the report
([report.md](../bench/results/bittorrent-2026-12-16/report.md)). Pairs: seeder -> leecher.

| Pair | window 1 | window 2 | 14-round median (min-max) | / lt-lt |
|---|---:|---:|---:|---:|
| akio-akio | 1,755.7 | 1,756.5 | 1,756.2 (1,697.1-1,757.4) | **2.64** |
| lt-lt | 639.0 | 890.4 | 665.0 (591.7-942.1) | 1.00 |
| akio-lt | 879.9 | 863.1 | 871.5 (749.0-952.4) | **1.31** |
| lt-akio | 1,642.0 | 1,414.2 | 1,457.2 (864.3-1,818.4) | **2.19** |

akio's client is ahead of libtorrent in both roles: 2.64x with each client on both sides, 1.31x
as the sender (same libtorrent leecher) and 2.19x as the leecher (same libtorrent seeder).
akio's pair is steady (1,697-1,757); libtorrent's own pair varies 592-942 (window medians 639
and 890) — the reference ran its defaults. The earlier 2,180 MiB/s `bt-bench` figure is
in-process in-memory and not comparable. Not measured: losing peers and multi-peer swarms,
trackers/DHT, uTP, MSE/RC4, v2/hybrid torrents, web seeds, real disk, libtorrent 2.0.11 and a
tuned reference.

## A peer's own configuration on an RtcServer (M15-T28, 2026-12-16)

The row's feature (ADR-187, akit A259): `RtcServer::accept_offer_with(config, offer, handler)`
and `create_offer_with(config, handler, f)` (and the same on `Endpoint`) build the peer from
`config` instead of the server's configuration closure (`RtcServer::config`); the ICE mode,
candidates, peer limit and connect timeout stay the server's. Measured on the benchmark host
(Ryzen 7 7800X3D, Linux 7.0.0-44) in two windows with
`crates/akio-webrtc/examples/peer-config-bench.rs`: one `RtcServer` whose closure and whose
argument are the same configuration (VP8 and Opus only) answering the same full SDP offer
(audio and video, every codec) from an `Endpoint`; one fresh process per round, paths
alternating order, the processes pinned to CPUs 2-9, `fit-llm` inactive every round, 7 rounds.
`accept`: 2000 offers accepted and each peer closed; `setup`: the server's answer to both
sides' `on_connected`; `media` and `srv-cpu`: one 8 kB VP8 stream, media MB/s the server peer
received and the server I/O thread's CPU per MB. Medians and ranges in the report
([report.md](../bench/results/peer-config-2026-12-16/report.md)).

| Part | unit | closure | with (`accept_offer_with`) | with / closure |
|---|---:|---:|---:|---:|
| accept (2000 peers accepted and closed) | µs/peer | 55.50 | 55.60 | 1.00 |
| setup, server answer to both connected | ms | 0.87 | 0.86 | 0.99 |
| media, server peer received | MB/s | 154.20 | 154.40 | 1.00 |
| server I/O thread | µs/MB | 3,630.14 | 3,631.34 | 1.00 |

The configuration argument costs nothing measurable: both paths make the same peer from the
same configuration, and the closure path's one extra step per peer (a lock, an `Arc` clone and
the call) does not show on a ~55 µs accept that both paths pay for with a fresh DTLS identity,
ICE agent and SDP answer — media 154.4 against 154.2 MB/s, server CPU 3,631 against 3,630
µs/MB, setup 0.86 against 0.87 ms. The call exists and works (the crate's
`a_peers_own_configuration_over_the_servers` test covers the per-peer codecs and the peer
limit), so "none needed" stands. A first window ran before the untimed warm-up that now
precedes the media part: the first call of a fresh process took ~1.6 ms to connect and the
second ~0.8 ms, so its setup medians split by position, not by path (`raw/run1`). Not measured:
per-peer configurations differing between peers at once, other codecs, audio, data channels,
`create_offer_with`, a real network, loss, memory, concurrent accepts, other CPUs/OSes, a
prebuilt configuration reused across peers.
## Hooks for a server embedding akio-turn (M15-T27, 2026-12-16)

`akio-turn`'s relay benchmark (`crates/akio-turn/examples/turn-relay-bench.rs`, extended with the
server threads' CPU per relayed datagram from `/proc/self/task/<tid>/schedstat` and a
`TURN_BENCH_HOOK=none|relay|event|both` switch), 8 client/peer pairs × 100-byte datagrams blasted
both ways, one I/O thread, 4 s window after 1 s warm-up, 7 rounds rotating the variants, on the
benchmark host under `quiet.sh`, akio `35ec158d`. The server's threads are those taken after
`engine.start()` and before the bench's own senders/receivers are spawned (the I/O thread and the
sweep; the TURN timer thread is not in the set — the benchmark's raw `Client` uses the sweep
thread); every other process on the host used 12-36 ms a second (the strata engine idle up to
2 ms/s), no row marked contended.

| Hook | µs per relayed datagram (median) | per-round ratio vs none, median (range) |
|---|---:|---:|
| none | 9.010 | – |
| `on_relay` (counts payload bytes) | 9.019 | **1.0014** (0.9938-1.0865) |
| `on_event` (counts events) | 9.016 | **0.9986** (0.9965-1.1167) |
| both | 9.021 | **1.0026** (0.9617-1.1075) |

Rounds 2-7 (steady clock): 0.9998 / 0.9985 / 1.0018 of none — the ADR-186 hooks cost within ±0.2%
of the per-datagram CPU, and the server threads' CPU per datagram (9.01 µs at 87k datagrams/s, the
threads at ~785 ms/s) is the measurement the throughput benchmark (±15%) could not give. A trial
removing the second allocation lookup per datagram (`pass` taking the allocation the caller already
holds) measured trial/base 0.9947 (no hook) and 0.9933 (both hooks) — 0.5-0.7% fewer µs per
datagram, below the +3% bar: not kept. The wide ends of the ranges are the CPU clock ramp in round
1 (107k datagrams/s, 8.07 µs/datagram). Not measured: other pairs/thread counts/datagram sizes, a
paced rate, the per-direction CPU split, `on_relay` refusing datagrams, the peer filter,
TURN-over-TCP allocations, the `stats()` call, `TurnCore` without the engine. Report:
`bench/results/turn-hooks-2026-12-16/report.md`.

## MD4 against OpenSSL (M15-T30, 2026-12-16)

The row's MD4 (ADR-202, akit A331), the NT hash of NTLMv2: akio-crypto's `Md4::digest`
(`crates/akio-crypto/examples/md4-bench.rs`) against **OpenSSL 3.0.13**'s MD4 through its
**legacy provider** (`bench/results/md4-2026-12-16/tools/openssl-md4-bench.c`, one-shot
`EVP_Digest` with `EVP_md4()`; headers from the host's `libssl-dev` unpacked under `/root`),
on the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44) in one quiet window: one process per
measurement, 300 ms each, the tools alternating order by round, CPUs 2-9, 7 rounds; both print
the RFC 1320 `MD4("abc") = a448017aaf21d8525fc10ae87aa6729d`. `16 KiB`: MB/s of MD4 over a
16 KiB buffer (the cryptography table's MD5 row size); `32 bytes`: ns per digest of 32 bytes,
a 16-character UTF-16LE password = one NTLM NT hash. Medians and ranges in the report
([report.md](../bench/results/md4-2026-12-16/report.md)).

| Operation | unit | akio | OpenSSL 3.0.13 | akio / OpenSSL |
|---|---:|---:|---:|---:|
| MD4, 16 KiB | MB/s | 646.6 | 1,753.1 | 0.37 |
| one NTLM NT hash, 32 bytes | ns/digest | 118.0 | 210.4 | **0.56** |

OpenSSL's C MD4 is 2.7x faster on bulk data (0.37x); on the use the row is about, one password
hash per NTLM login, akio's one-shot digest is faster in absolute time (118.0 against 210.4
ns — OpenSSL's one-shot `EVP_Digest` allocates its context per call, akio's `Md4::digest` is
stack-only). "None needed" therefore stands: 0.12 us per NT hash, and no akio path hashes bulk
data with MD4. Not measured: a reused `EVP_MD_CTX` or streaming MD4 on OpenSSL, inputs over
16 KiB, HMAC-MD4, NTLMv2's full computation, CPU per byte, other CPUs/OSes, RustCrypto's
`md-4`.
## BitTorrent peer filter, connection and dial bounds, disk queue, limits in place (M15-T29, 2026-12-16)

`akio-bittorrent`'s `bt-bench` (in memory, one seeder and one leecher in the process, a fresh
leecher per transfer), extended by environment switches only: an accept-all `PeerFilter`
(`BT_BENCH_FILTER=1`, its closure counts its calls), `max_conns=2`, `max_half_open=1`,
`max_peers_per_torrent=2` (`BT_BENCH_BOUNDS=1`), `Client::set_limits`/`set_filter` on the leecher
every 10 ms while the transfer runs (`BT_BENCH_INPLACE=1`), `BT_BENCH_DISK_QUEUE=<bytes>`. One
512 MiB torrent, 256 KiB pieces, TCP, plain, 8 transfers per row, 5 variants (base, filter, bounds,
inplace, all), 7 rounds rotating the order, on the benchmark host under `quiet.sh`, akio `29c2dffe`.
The same binary in every row.

| Variant | median MiB/s | all-row ratio vs base, median (range) | contended rows | uncontended rows: ratio, median (n) | filter calls / row | in-place changes / row |
|---|---:|---:|---:|---:|---:|---:|
| base | 2,145.7 | – | 2/7 | – | 0 | 0 |
| filter | 2,137.2 | 0.9963 (0.9816-1.0210) | 2/7 | **0.9984** (4) | 48-50 | 0 |
| bounds | 2,142.8 | 1.0081 (0.9815-1.0167) | 4/7 | **0.9901** (2) | 0 | 0 |
| inplace | 2,130.4 | 0.9943 (0.9702-1.0118) | 4/7 | **0.9873** (2) | 218-223 | 193-197 |
| all | 2,155.3 | 1.0014 (0.9809-1.0105) | 3/7 | **1.0014** (3) | 265-271 | 192-197 |

The all-row ratios are biased by contended rows (bounds and inplace; bounds' sign flips against its
uncontended 0.9901); the conclusion rests on the uncontended pairs, whose per-round ratios span
0.9702-1.0210 (-2.98% to +2.10%). No throughput cost on those: filter 0.9984, bounds 0.9901,
inplace 0.9873, all 1.0014. The switches ran: the filter
closure saw 48-50 calls per row (~6 per transfer, per connection or dial), the seed read back
`max_conns=2 max_half_open=1 max_peers_per_torrent=2`, the in-place thread made 24-25 changes per
transfer. The measured cost is a relaxed load per block request (the disk queue bound's two
relaxed loads), one compare-and-swap per dial, two relaxed loads per connection attempt and one
filter call per connection or dial — none per byte or per piece. Other processes' CPU 6-896 ms/s
(15 of 35 rows over 50, marked contended: 2/7 base, 2/7 filter, 4/7 bounds, 4/7 inplace, 3/7 all;
the stratum engine 0.0-1.5 ms/s, the spikes' source is not named by the metric). Not measured: real disk
I/O and the disk queue bound filling (in-memory storage: the cost is on the block-request path),
many peers/connections and the refusal paths (one peer: the bounds are exercised and allowed),
per-dial latency, `refilter` with many peers, a client on the caller's engine, other disk-queue
values. Report: `bench/results/bittorrent-limits-2026-12-16/report.md`.

## A TLS client over the caller's blocking transport (M15-T31, 2026-12-16)

`crates/akio/examples/tls-client-bench.rs`: `BlockingTls` over a blocking `TcpStream` (the caller's
thread) against `Tls` on an akio engine's I/O thread, both against the same in-process echo server
(`Tls::server` on an engine listener); one self-signed ECDSA P-256 certificate, TLS 1.3, X25519,
no tickets, resumption, early data or ALPN. Handshakes: 1,000 sequential full handshakes, the
time from the connect/dial to the echoed byte and the close. Records: 512 MiB of plaintext echoed
in writes of 1 KiB, 16 KiB and 64 KiB, 8 writes in flight (the blocking client refills after each
read, the async client on each arrival), timed to the last echo with the server's echo inside the
time. 7 rounds, the two clients alternating order, the process pinned to CPUs 2-9, `quiet.sh`;
"other" processes 0.0-27.8 ms/s, the qwen/strata engine 0.0-4.6 ms/s, no row contended.

| Scenario | async `Tls` | blocking `BlockingTls` | blocking / async (median, range) |
|---|---:|---:|---:|
| handshakes/s | 2,803.9 | 2,775.6 | **0.989** (0.979-1.014) |
| records 1 KiB, MB/s | 396.4 | 392.2 | **0.991** (0.967-1.004) |
| records 16 KiB, MB/s | 2,466.1 | 2,192.7 | **0.885** (0.873-0.950) |
| records 64 KiB, MB/s | 2,198.4 | 2,070.3 | **0.962** (0.937-1.060) |

Medians with the range of the per-round values; MB/s is plaintext echoed. The handshake and the
1 KiB records are the same on the caller's thread; the 16 KiB records are 0.885 and the 64 KiB
0.962 of the async path — plausible cause (not isolated): the blocking client seals, writes through
and flushes each write (a write syscall per record) where the engine batches a loop's writes. No
production change. Not measured: TLS 1.2, kTLS, resumption/0-RTT, post-quantum key shares, client
certificates, revocation, other suites and certificates; other record sizes and flows, other
windows, the write/read split; a real network, other blocking transports, many connections, other
work on the caller's thread. Report: `bench/results/tls-client-2026-12-16/report.md`.

## Sequential download (in order) against rarest first (M15-T32, 2026-12-16)

The row's sequential download, each file's bytes had (ADR-199, akit A320):
`AddOptions::sequential` / `Torrent::set_sequential` and the in-order piece pick, beside
`Torrent::file_progress()`. `bt-bench` (one seeder, one leecher per transfer, in memory,
`threads=2`, TCP plain) with two environment switches added for this row —
`BT_BENCH_SEQUENTIAL=1` (the in-order pick; unset is the rarest-first pick it had before, plus
one `bool` read per pick — T29's base 2,145.7 MiB/s was a single-file torrent, this one is 8
equal files, not directly comparable) and `BT_BENCH_FILES=8` (the 512 MiB payload as 8 equal 64 MiB files,
so each file's bytes had are reported: files completed in index order, file 0's completion
percent, and `file_progress()` checked against the file lengths and timed per call on the
completed torrent). One `bt-bench` run per variant per round (8 transfers each), variant order
alternating by round, CPUs 2-9, one quiet window on the benchmark host (Ryzen 7 7800X3D, Linux
7.0.0-44), 7 rounds. Medians and ranges in the report
([report.md](../bench/results/bittorrent-sequential-2026-12-16/report.md)).

| Metric | rarest first | in order (sequential) | in order / rarest first |
|---|---:|---:|---:|
| MiB/s, median of the 7 round medians (min-max) | 2,248.7 (2,223.5-2,319.1) | 2,327.2 (2,297.2-2,351.5) | **1.035** |
| same-round ratio, median (min-max) | | | 1.033 (0.991-1.040) |
| files completed in index order, median of 56 (min-max) | 5 (3-6) of 8 | **8 (8-8) of 8** | |
| file 0's bytes all had, median % of the transfer | 100 (99-100) | **16 (15-17)** | |
| `file_progress()` per call, µs, median | 2.8 (2.8-2.9) | 2.8 (2.8-2.9) | |
| `file_progress()` returned every file's length | 56/56 | 56/56 | |

Round medians are `statistics.median` of a round's 8 transfers (the mean of the two middle
values) and the MiB/s row is the median of the 7 round medians; `bt-bench`'s printed median
takes the upper middle (2,254.9 and 2,334.4 for the medians of its 7 printed round medians,
the same ratio 1.035). With one seeder the in-order pick is not slower — +3.5% in its favour
(the in-order reads), the same-round ratios 0.991-1.040 (median 1.033; only round 4 at 0.991
is below 1), no in-order cost to report; the cost in a swarm, where in order spreads pieces less across peers,
is the caller's choice, as in fib (ADR-199) and is not measured. In order completes the 8
files in index order in every transfer and file 0's bytes are all had at 16% of the run;
rarest first, picking randomly among equal-availability pieces with one seeder, completes
files in order 5 of 8 on average and file 0 only at the end. `file_progress()` reads the
piece state: 2.8 µs per call on the completed 8-file, 2048-piece torrent, every file's length
in all 56 transfers on each side. Not measured: multi-seeder swarms, other piece orders, real
disk, uTP/RC4, v2/hybrid torrents, files that are not a multiple of the piece length,
empty/padding/shared pieces, `file_progress()` during a download, `pieces()` cost, CPU per
byte, other CPUs/OSes.

## A torrent's own storage directory or opener (M15-T34, 2026-12-16)

The row's feature (ADR-196, akit A286): `AddOptions::dir` (a `FileStorage` below the directory
once the info dictionary is known, instead of `ClientConfig::data_dir`) and
`AddOptions::storage_opener` (`StorageOpener`, `Arc<dyn Fn(&Info) -> Arc<dyn Storage>>`);
both feed the torrent's storage factory, `storage` wins over both, the opener over `dir`, and
the opener is called once under the torrent's lock. `bt-storage-bench` (new example) compares
them on the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44), one process per round, the
paths alternating order, CPUs 2-9, 7 rounds, files below `/dev/shm` (tmpfs): dir = a fresh
directory the client makes a `FileStorage` below, opener = the caller's closure making the
same `FileStorage` and counting its calls; same 256 MiB payload and torrent, one seeder in
memory. `add`: 2000 small torrents each into a fresh directory, µs per add; `rate`: one 256
MiB download into the `FileStorage`, MiB/s from add to complete (the written file checked);
`opener-calls`: the closure's calls, expected 2001 = 2000 adds + the download's torrent. Report
with medians and ranges: [report.md](../bench/results/bittorrent-storage-2026-12-16/report.md).

| Part | dir | opener | medians opener/dir | same-round ratio, median (min-max) |
|---|---:|---:|---:|---:|
| add, µs per torrent | 4.7 | 4.6 | 0.979 | 0.979 (0.958-1.043) |
| download, MiB/s | 2,398.2 | 2,411.7 | 1.006 | 0.998 (0.938-1.060) |
| opener calls (once per torrent) | – | 2,001 in all 7 rounds | – | – |

The choice is once per torrent: the opener is called once per torrent (2,001 in every round)
and the dir path uses the same per-torrent storage factory; the add is 4.7 against 4.6 µs per
torrent (within the spread of a ~5 µs operation) and the download 2,398.2 against 2,411.7
MiB/s (the same `FileStorage` underneath). "None needed" stands: microseconds and one call
per torrent, not per piece or block. Not measured: real disk, other storage kinds, the
`storage` > opener > `dir` precedence, magnet links' info arrival, many concurrent torrents,
memory, other CPUs/OSes.
## A BitTorrent reader of a torrent's bytes, and file priorities (M15-T33, 2026-12-16)

**(a) `bt-bench` A/B, no reader and no priorities.** The feature (ADR-196, akit A287) is already on
main (`906253d36`), so the row's "against main" is the tree it was written against: the same
`bt-bench.rs` file (`git diff 9772e107 906253d36 -- crates/akio-bittorrent/examples/bt-bench.rs` is
empty) built from `9772e107` and from `906253d36`, release, `bt-bench 256 5 tcp plain` (no reader,
no priorities, no sequential, no filter), 7 rotating rounds with a third binary `cur` (main
`dcd01fce` + the harness), CPUs 2-9, `quiet.sh`.

| binary | tree | median MiB/s | per-round ratio vs `9772e107`, median (range) |
|---|---|---:|---:|
| `tb` | `9772e107` (before the reader/priorities) | 2,541.0 | – |
| `tf` | `906253d36` (the feature) | 2,545.3 | **1.0048** (0.9669-1.0376) |
| `cur` | main `dcd01fce` + the harness | 2,457.2 | **0.9765** (0.9531-0.9852) |

`cur` against `906253d36`: 0.9766 (0.9391-0.9889). The picker's extra map and `Vec` per candidate
piece costs nothing measurable (1.0048); the current tree is 2.4% below the pre-feature tree from
changes between the feature and main (A284's gate checks per block request, A320's pick, others),
not from this feature — reported, not isolated.

**(b) Streaming one file through `Reader` at a paced seeder** (`bt-reader-bench`, new example):
one 32 MiB file, 64 KiB pieces, in memory; seeder paced at 16 MiB/s (`RateLimits`); leecher added
paused, a `Reader` (default 4 MiB readahead), `resume()` starts the clock; a byte at 0 first, then
the 4 MiB ranges in order, each issued after the previous answer; 7 alternating rounds against the
same torrent with no reader (`wait_complete` — a whole-file time, not a first byte).

| | median (range) |
|---|---:|
| time to the first byte | **2.1 ms** (2.0-2.3) |
| ranges, cumulative ms | 77.9, 379.1, 579.5, 880.3, 1,081.5, 1,382.3, 1,583.5, **1,884.8** |
| reader's total | 1,884.8 ms (1,881.7-1,886.3) |
| no reader, whole file | 1,883.8 ms (1,881.9-1,884.8) |
| ratio no-reader / reader total | 0.9995 (0.9981-1.0013) |

The 16 MiB/s pace sets the total time whichever order the pieces come in, so the two totals are
equal; the reader's evidence is the first byte (2.1 ms) and the per-range times against the
whole-file 1,883.8 ms. Other processes 0.0-26.9 ms/s, the qwen/strata engine 0.0-4.8 ms/s, no row
contended. Not measured: file priorities (`Skip`/`High`/`Normal`, shared pieces, changes
mid-download), other torrent/reader shapes (multi-file, other piece/range sizes, out-of-order
reads, several readers, other readahead), the picker under a large swarm, the source of the
current tree's 2.4%, a real network, uTP/encryption, a slow disk, memory. Report:
`bench/results/bittorrent-reader-2026-12-16/report.md`.

## A torrent's trackers, peer sources, web seeds, recheck; a build of chosen files (M15-T35, 2026-12-16)

`bt-state-bench` (new example), 7 rounds of three invocations under `quiet.sh`, CPUs 2-9.
**State reads on demand** (the median of 10,001 calls): `Torrent::trackers()` 0.18 us a call with
8 trackers (0.17-0.22), `web_seeds()` 0.15 us with 8 web seeds (0.15-0.16), `peers()` (the
connected peers) 0.19 us with 8 (0.19-0.21) and 0.02 us with none; `PeerInfo` is 112 bytes and
`PeerSource` 1 byte (`TrackerState` 160, `WebSeedState` 88). **Builds** of 8 files of 32 MiB, 64 KiB
pieces, page cache warm: `build_path` 2,177 MiB/s (2,168-2,187), `build_path_files` with all 8
chosen 2,170 (2,156-2,171) and with 2 of 8 chosen 2,169 (2,032-2,173) over their 64 MiB; a
`stop_flag` never set 2,166 (2,144-2,169) — per-round ratio **0.9982** (0.988-1.0037) against no
flag; a flag set 20 ms into a 256 MiB build returns `Stopped` **36.3 us** later (29.8-45.5), the
time of one 64 KiB read and its hash (30 us at this rate). **`Torrent::recheck()` in place**: 64
MiB (1,024 pieces) in memory in **28.6 ms** (2,234 MiB/s — the median of the seven printed rates; 64 MiB / 28.6 ms is 2,237) against removing the torrent and adding
it again **28.2 ms** (per-round ratio 0.983, 0.9825-0.993) — the hashing work is the same, the
recheck keeps the torrent, its peers and its resume state. Other processes 0.0-96.3 ms/s (2 of 21
invocations over 50 ms/s, 11 rows marked contended, their values inside the ranges), the engine 0.0
ms/s, load average 0.82-0.94 (the benchmark's threads plus the other processes). No production
change. Not measured: more trackers/web seeds/peers and other states (hybrid per-hash entries,
live trackers, failing web seeds, other `PeerSource` values); the tracker/DHT/LSD/PEX/web seed
network paths; disk-backed recheck and builds, other sizes, a stopped build waiting on I/O, a
recheck with peers or readers; the 1.5% in-place vs readd difference. Report:
`bench/results/bittorrent-state-2026-12-16/report.md`.

## Tracker store: a bound of all peers, settings in place, hooks, fib's answers (M15-T36, 2026-12-16)

The row's feature (ADR-196, akit A285): the tracker store's `max_total_peers` bound, settings
changed in place behind `RwLock<Arc<TrackerConfig>>`, the `allow_fn`/`authorize` hooks, and
answers that follow fib's tracker. A285 is in main (`d6240cd62`) and the tracker code is
unchanged since, so the A/B is the tree before it (`8f165a95`, `d6240cd62~1`) against the tree
with it (the branch tree) — neither side is called main. `tracker-bench` (new example) is the
same source for both trees and calls `handle_udp`/`handle_http` in-process, one fresh server
per run, default config, no hooks set, one process per (mode, tree) per round, the tree order
alternating, CPUs 2-9, 7 rounds: `udp` (200 leecher peers re-announcing, num_want 50),
`udp-churn` (new and stopped peers alternating), `http-compact` (`compact=1`, `numwant=50`),
`http-noncompact` (`compact=0`), `http-default` (the bare announce: fib's answers) and
`http-churn`; 200,000 announces. Report with medians, ranges and the answer bytes:
[report.md](../bench/results/tracker-store-2026-12-16/report.md).

| Mode | base announces/s | new announces/s | medians new/base | same-round new/base | answer bytes |
|---|---:|---:|---:|---:|---:|
| udp | 1,057,348 | 1,025,072 | 0.969 | 0.967 (0.952-0.988) | 320 -> 320 |
| udp-churn | 2,799,882 | 2,648,510 | 0.946 | 0.965 (0.939-1.316) | 20 -> 20 |
| http-compact | 708,890 | 649,785 | 0.917 | 0.917 (0.903-0.923) | 360 -> 380 |
| http-noncompact | 68,842 | 69,398 | 1.008 | 1.009 (0.987-1.041) | 1,508 -> 1,528 |
| http-default | 1,057,179 | 681,303 | 0.644 | 0.643 (0.624-0.660) | 58 -> 380 |
| http-churn | 1,220,771 | 1,020,378 | 0.836 | 0.837 (0.828-0.849) | 56 -> 76 |

The tree with A285 is slower on the per-request path: the cost of the `RwLock<Arc<TrackerConfig>>`
read and `Arc` clone per request, the stricter fib's-answers parser, the `external ip` field
(360 -> 380 bytes), the `max_total_peers` atomic per new or leaving peer and the hook checks —
3-8% of announces/s on the like-for-like paths, 16% on the tiny-answer churn, within noise
where the answer building dominates (http-noncompact 1.008). `http-default` 0.644 is the
fib's-answers content: the old tree treated a missing `left` as a seeder and answered no peers
(58 bytes) where the new one treats it as a leecher and answers 50 (380 bytes), not a
like-for-like cost. New-tree variants (the old tree has none; baseline against variant in one
process): hooks 0.929 (400,400 calls = one `allow_fn` and one `authorize` per announce plus
the warm-up's 400), the bound full at 100 peers 0.992 (`peers()` 100,000 baseline — its
per-swarm cap — vs 100), settings swapped every ~200 µs 1.000 (`peers()` 200 before and after:
the swarms kept). Optimized: no further pass — no measured win for a change, the per-request
work is the minimal one the row's left names.

## A BitTorrent client on the caller's engine (M15-T37, 2026-12-16)

`bt-bench` with one new env switch (`BT_BENCH_ENGINE=1`): one started engine
(`udp_client_threads(2)`, `client_threads(2)`) passed as `ClientConfig::engine` to the seeder and
every leecher, against the client's own engine; a third binary is `bt-bench` of `55a687f10^` (the
tree the feature commit `55a687f10`, ADR-196 akit A283, was written against; the same harness file,
not main). 7 rotating rounds, CPUs 2-9, `quiet.sh`. **TCP** (`256 5`): base 2,489.2, own 2,473.7,
caller 2,488.5 MiB/s — caller/own **1.014** (0.962-1.033), base/own **0.995** (0.993-1.056): the
caller's engine costs nothing measurable and the default path did not move. **uTP** (`16 3`; uTP at
256 MiB ran at ~13 MiB/s and was stopped): base 3.9, own 7.8, caller 5.2 MiB/s (own 2.6-15.3, caller 3.5-10.3) —
caller/own 0.825 (0.340-3.0), base/own 0.757 (0.190-2.42): uTP is slow and too variable here to
resolve a difference. The uTP rows ran through the caller engine's bound socket: `Client::join_engine`
adds the TCP listener (`Engine::add_listener`) and binds the UDP socket (`Engine::bind_udp`) with
`UdpPort::attach_binding`, the first datagram to a peer going through `UdpBinding::send_to` and the
rest through the peer's connection as before — by code reading plus the rows running, no
per-datagram count. Other processes 3.4-20.2 ms/s, the qwen/strata engine 0.0-3.4 ms/s, no row over
the 50 ms/s threshold; load 0.10-0.96. No production change. Not measured: other engine configs
(thread counts, a UDP listener instead of `udp_client_threads`, other backends, an engine with its
own listeners or other traffic, more clients), uTP's rate and its cause, other swarms/payloads/
RC4/DHT/trackers/web seeds on the caller's engine, a real network, close/join timing. Report:
`bench/results/bittorrent-engine-2026-12-16/report.md`.

## A WebSocket's reads held, its drain heard, its peer's address (M15-T38, 2026-12-16)

The row's feature (ADR-183, akit A236): `WsSender::hold_reads`, `on_drain`, `peer_addr` over
TCP/TLS, the HTTP/2 streams and HTTP/3; the HTTP/2 client WebSocket's link keeps a held flag
read by each DATA frame. A236 is in main (`c32f75b0e`, parent `8743e7e81`); later changes touch
the same crates, so the A/B is base `8743e7e81` (before A236) against feat `c32f75b0e` (A236)
with cur = the branch tree, none called main. Echo: `wsq-bench ws h1|h2|h3 2 32 64 epoll 2`
(32 connections, 64-byte messages, one in flight, 2 I/O threads, 500 ms warm-up + 2 s, one
process per (proto, tree) per round, tree order rotating, CPUs 2-9, 7 rounds); the like-for-like
h1 control is `wsq-bench-onmsg` (an `on_message`-only client handler, the same owned path on
all three); the h1 wsq-bench fast path gives 0 msgs/s (32 stalled) on base — A236's
`dial_blocking` `on_message_ref` fix, not a data-path cost. Report with medians and ranges:
[report.md](../bench/results/websocket-pacing-2026-12-16/report.md).

| Protocol | base msgs/s | feat msgs/s | cur msgs/s | feat/base | same-round feat/base | CPU us/msg |
|---|---:|---:|---:|---:|---|---:|
| h2 | 202,329 | 202,351 | 210,409 | 1.000 | 0.998 (0.988-1.004) | 19.25 -> 19.23 |
| h3 | 306,163 | 305,204 | 304,966 | 0.997 | 0.997 (0.994-1.005) | 12.49 -> 12.65 |
| h1, like-for-like | 381,007 | 380,225 | 377,787 | 0.998 | 1.000 (0.992-1.005) | 10.51 -> 10.53 |
| h1, wsq-bench fast path (the A236 fix) | 0 (32 stalled) | 379,674 | 377,451 | -- | -- | -- |

The h2 client DATA held-flag read costs nothing measurable (1.000), h3 and the like-for-like
h1 are unchanged (0.997, 0.998); cur gains 4.0% on h2 from later changes. Relay
(`ws-relay-bench`, cur only, 16 KiB messages, 200 µs sink pace, 500 ms + 2 s, 7 rounds
rotating): paced 3,993 delivered/s, 0 drops, 72 holds = 72 drains, peak 13.3 MiB (12.5
before; 110.9 messages = 1.73 MiB per hold: the 128 KiB watermark plus ~1.6 MiB in flight);
drops 3,994/s delivered, 151,518/s accepted, 295,046 dropped; queue 3,991/s delivered, 315,273
refused sends, peak 140.5 MiB (107.5 before). Optimized: checked, no further pass — no
measurable data-path cost, and the pacing delivers every message at the sink's pace with 0
drops and bounded memory.

## A connection's own send-queue bound (M15-T39, 2026-12-16)

Same-run A/B, base `d9434ee3e^` (the tree the feature was written against, not main) against feat
`d9434ee3e` (ADR-181, akit A234: every send reads the connection's own bound, an `Option` in
`WriteState` (+16 bytes) under the write lock it already takes, before the engine's live value),
the same harness sources in both (`bench-server`, `http-bench`, `echo-bench`), 9 combinations a
round, the order alternating, server CPUs 0-3, load 4-11, 4 complete paired rounds of 5 planned
(the run stopped during round 5; 5 zero-rate runs reported and excluded). TCP echo 64 B × 256
(`bench-server tcp … 4 <epoll|uring> echo` + `echo-bench … 256 64 2 8 tcp`; event loops with
`AKIO_DEFAULT_SCHEDULING=event-loops`, work stealing with the default epoll scheduling); HTTP/1.1
plaintext keep-alive and pipelined 16 (`http-bench … 4 <epoll|uring|work-stealing>` + `h2load -D 2
-t 8 --h1 -c 256` and `-m 16`):

| scenario | epoll (event loops) | io_uring | work stealing |
|---|---:|---:|---:|
| TCP echo 64 B × 256 | 1.0019 (0.9670-1.0213) | 1.0039 (0.9950-1.0515) | 0.9902 (0.9741-1.0109) |
| HTTP/1.1 keep-alive plaintext | 1.0027 (0.9962-1.0150) | 0.9978 (0.9938-1.0035) | 0.9974 (0.9923-1.0148) |
| HTTP/1.1 pipelined × 16 | 1.0016 (0.9923-1.0146) | **1.0270 (1.0257-1.0427)** | 0.9989 (0.9971-1.0255) |

feat/base req/s per-round ratio, median (range); base/feat medians: echo 630,140/633,259 (epoll),
710,873/716,362 (uring), 629,483/627,285 (ws); keep-alive 545,659/547,504, 599,758/598,664,
484,883/486,002; pipelined 4,124,960/4,120,532, 4,608,432/4,727,184, 3,845,120/3,870,848. The
bound read costs nothing measurable on 8 of 9 combinations; pipelined on io_uring is 1.027 (feat
faster) — reported, not an optimisation, not seen on the other pipelined or io_uring rows. Other
processes 0.0-44.2 ms/s, the qwen/strata engine 0.0-5.0 ms/s, no row over the 50 ms/s threshold;
load 0.18-4.56 (the benchmark's servers and load tools plus other processes). No production
change. Not measured: the memory per connection at 100k idle connections (16 bytes is the
struct's size), a connection that sets its own bound (`None` everywhere here), raising/lowering it
under load and the `Overloaded` path, large sends/file sends/held-back ordered responses, other
payload sizes/connection counts/threads/CPUs, io_uring options, DPDK, kTLS, real networks; the
zero-rate runs' and the shortened run's causes. Report:
`bench/results/akio-queue-bound-2026-12-16/report.md`.

## Connection handles, close deadlines, accept and close hooks (M15-T40, 2026-12-16)

The row's feature (ADR-180, akit A232): `ConnHandle` (id, addresses, close, idle timeout, close
at / after, cancel), a close generation on `ConnInner` (+8 bytes), `Listener::on_accept` /
`on_close` and the hooked acceptor (one boxed handler wrapper per connection with `on_close`),
`Context::connection` in akio-http. A232 is in main (`7fc1db893`, parent `f1f7aa619`); the A/B
is base `f1f7aa619` (before A232), feat `7fc1db893` (A232) and cur = the branch tree, none
called main. The no-hooks A/B uses `conn-plain-bench` (no A232 API, the same source in all
three); the hooks and deadline use `conn-hook-bench` on feat and cur; both are one body of
code. 16 blocking clients and 2 epoll I/O threads in one process: TCP churn (connect, 64 B
echo, shutdown write, read to the server's close) and HTTP/1.1 short connections (`GET
/plaintext`, `Connection: close`), plain / `on_accept` + `on_close` (one boxed wrapper per
connection) / `close_after(60 s)` in `on_accept` (a posted task and a wheel timer per
connection), 500 ms warm-up + 2 s, one process per (scenario, tree) per round, tree and
scenario order rotating, CPUs 2-9, 7 rounds. Before every run the script waits until the host's
`nf_conntrack` table has 350,000 entries free (the first window filled it; see
[report.md](../bench/results/conn-hooks-2026-12-16/report.md)).

| Scenario | base conns/s | feat conns/s | cur conns/s | feat/base ratio of medians | feat/base same-round median (min-max) |
|---|---:|---:|---:|---:|---|
| TCP churn, plain | 76,519 | 76,885 | 78,229 | 1.005 | 0.998 (0.997-1.013) |
| HTTP/1.1 short, plain | 85,819 | 85,718 | 89,780 | 0.999 | 0.995 (0.734-1.001) |

| Scenario | tree | plain conns/s | hooks conns/s | hooks/plain ratio of medians (same-round median, min-max) | deadline conns/s | deadline/plain ratio of medians (same-round median, min-max) |
|---|---|---:|---:|---|---:|---|
| TCP churn | feat | 76,885 | 77,951 | 1.014 (1.003, 0.982-1.034) | 73,744 | 0.959 (0.963, 0.879-0.999) |
| TCP churn | cur | 78,229 | 82,090 | 1.049 (1.023, 0.994-1.061) | 76,774 | 0.981 (0.968, 0.919-1.005) |
| HTTP/1.1 short | feat | 85,718 | 85,751 | 1.000 (1.000, 0.956-1.092) | 82,827 | 0.966 (0.962, 0.927-1.403) |
| HTTP/1.1 short | cur | 89,780 | 89,364 | 0.995 (0.990, 0.425-1.005) | 84,680 | 0.943 (0.940, 0.898-1.030) |

The clean round (round 5; the other six timed rounds and all three memory rounds are
CONTENDED by the 50 ms/s other-process rule — the external qwen4 campaign's helpers; fit-llm
inactive every round): plain feat/base 0.997 (churn) and 0.995 (HTTP), cur/base 1.038 and
1.050; hooks/plain 1.003 / 1.000 churn and 0.956 / 0.947 HTTP; deadline/plain 0.966 / 0.961
churn and 0.927 / 0.898 HTTP.

The 8-byte `ConnInner` growth does not move the no-hooks accept rate (ratio of medians 1.005
churn / 0.999 HTTP; same-round 0.998 / 0.995; clean 0.997 / 0.995); the hooks show no cost on
TCP churn (ratios of medians 1.014 / 1.049; same-round 1.003 / 1.023; clean 1.003 / 1.000) and
are not separable from the noise on HTTP (medians 1.000 / 0.995; same-round 1.000 / 0.990; clean
0.956 / 0.947), no more CPU per connection; the per-connection deadline costs 3.2-6.0% by the
same-round medians (medians 0.959 / 0.981 churn and 0.966 / 0.943 HTTP; clean 0.966 / 0.961 and
0.927 / 0.898) at about the same CPU per connection. Memory per connection at 100k idle connections (1 h deadline): base
plain 723 B, feat plain 739 (+16, the close generation), hooks 803 (+64), deadline 874 (+135),
cur plain 933 (later changes), hooks 997 (+64), deadline 1,069 (+136); all 100,000 accepted
(server fds +100,000). accepted = closed, still-open 0, connect-errors 0, conntrack table-full
lines 0 in every run. The first window (02:49:51-03:11:38Z) filled the host's conntrack table
(1,003 full-table lines, 17 stalled rows) and is kept in `attempt1-conntrack-full`; the clean
rerun made 12 conntrack waits and saw none. Optimized: checked, no further pass — no production
change; the no-hooks movement is within the rounds' spread (medians 1.005 / 0.999; same-round
0.998 / 0.995), the hooks show no cost on TCP churn (medians 1.014 / 1.049; same-round 1.003 /
1.023) and are not separable on HTTP (medians 1.000 / 0.995; same-round 1.000 / 0.990; clean
0.956 / 0.947), and the deadline's 3.2-6.0% (same-round) is the per-connection timer's price. Report: [report.md](../bench/results/conn-hooks-2026-12-16/report.md).

## Idle timeout per connection; UDP listener removal; HTTP/3 GOAWAY (M15-T41, 2026-12-16)

Same-run A/B, base `5a9580286^` (the tree the batch was written against, not main) against feat
`9a8c13f94` (ADR-155, akit A78/A22: idle timeout per connection, UDP listeners added/removed/
drained at run time, H3 GOAWAY when the server's UDP socket drains), 10 combinations × both trees
× 4 alternating rounds, server 0-3, load 4-11, quic-bench 0-7, 2 s loads, short per-row processes
with a resumable driver. The one harness difference: feat's `bench-server.rs` gains `AKIO_IDLE_MS`
→ `Config::idle_timeout` (absent in base). Per-round feat/base medians: HTTP/1.1 plaintext
keep-alive **0.9997** (epoll), **0.9933** (io_uring); pipelined × 16 **0.9924** / **0.9845**; TCP
echo 64 B × 256 with the idle timer armed (60000 ms, not firing) **0.9897** (epoll), **1.0197**
(io_uring, n=3), **1.0089** (work stealing); 64 B per-peer UDP echo **1.0072** (epoll), **1.0582**
(io_uring); HTTP/3 requests (`quic-bench h3 2 32`) **0.9778** — 0.978–1.058 overall, seven within
±1.6% (the largest h1pi io_uring 0.9845, 1.55% under 1) and the other three within their spread. One row of 80 (`2 feat echo uring`) gave no rate in three attempts and is excluded from its
ratio. `quiet.state` present and fit-llm inactive before/after every row (no row lost); other
processes 0.0-29.6 ms/s, the qwen/strata engine 0.0-5.0 ms/s, no row over the 50 ms/s threshold.
No production change. Not exercised/measured: runtime UDP listener removal/drain and the
drain-triggered H3 GOAWAY (quic-bench h3 is a steady request run; the UDP echo uses a listener
created with the engine); the memory per connection (16 bytes is the struct's size); a shorter
idle timeout that fires; HTTP/1.1 with idle_timeout armed; large sends/file sends, other sizes/
threads/CPUs, DPDK, kTLS, real networks, other QUIC/H3 configurations. Report:
`bench/results/akio-idle-udp-h3-2026-12-16/report.md`.

## HTTP/1 request targets in absolute form; `:path` form checks (M15-T42, 2026-12-16)

Same-run A/B on the quiet host, one window (10:38:24-10:44:57Z), base `fdd95418c` (the tree
before A200), feat `59800be97` (A200, in main), cur the branch tree (main `b2ed2d876` + this
harness); the same harness source in each tree (`http-target-server`, `abs-form-bench`; the
base tree's `quic-bench`), `h2load` nghttp2/1.59.0 for the h1/h2c rows. HTTP/1.1 keep-alive
and pipelined 16 (origin form: `h2load --h1 -c 256`, `-m 16`), h2c (`-c 64 -m 16`, prior
knowledge), HTTP/3 (`quic-bench h3 2 64`), the absolute-form HTTP/1.1 request
(`abs-form-bench absolute 2 32`) and its origin control (`abs-form-bench origin`); server CPUs
0-3 and load 4-11, in-process 2-9, 2 s loads, warm-up unmeasured, 7 rounds, scenario and tree
order rotating, one short process per row under a resumable driver (rows appended at once,
126/126, no retry, none lost). The origin-form and `:path` rows exercise A200's one-byte test
(and, for HTTP/1, the 16-byte `Request`); the absolute-form row is the split and one allocation
the row's note named. `cur`/base differences are later work, not A200; A200 is the only commit
touching the absolute-form request-target parse (`git log -S'fn absolute_form'` = 59800be97; the
later 90d702c38 `absolute_form` hit is the client proxy test name
`http_through_a_proxy_uses_the_absolute_form`, not this parse).

| Scenario | base req/s | feat req/s | cur req/s | feat/base ratio of medians | feat/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---|---:|
| HTTP/1.1 keep-alive (origin) | 543,295 | 542,038 | 501,928 | 0.998 | 0.997 (0.965-1.014) | 7.37 / 7.37 / 7.47 |
| HTTP/1.1 pipelined 16 (origin) | 4,039,392 | 4,042,216 | 4,991,240 | 1.001 | 1.002 (0.989-1.008) | 0.99 / 0.99 / 0.79 |
| h2c (HTTP/2 cleartext) | 3,108,856 | 3,093,176 | 2,875,288 | 0.995 | 0.996 (0.988-1.003) | 1.29 / 1.29 / 1.38 |
| HTTP/3 | 704,399 | 720,405 | 832,368 | 1.023 | 1.012 (0.968-1.092) | -- |
| HTTP/1.1 absolute form | 344,522 | 335,635 | 342,471 | 0.974 | 0.974 (0.971-0.984) | 12.82 / 13.01 / 12.93 |
| HTTP/1.1 origin (in-process control) | 345,289 | 347,007 | 349,751 | 1.005 | 0.998 (0.987-1.027) | 12.77 / 12.84 / 12.72 |

The origin form and the `:path` checks show no measurable cost of A200: keep-alive 0.998
(same-round 0.997, 0.965-1.014), pipelined 1.001 (1.002, 0.989-1.008), h2c 0.995 (0.996,
0.988-1.003), HTTP/3 1.023 (1.012, 0.968-1.092, ranges overlap; 0.09/0.09/0.06 datagrams out and
0.09/0.09/0.07 in per request, base/feat/cur),
origin control 1.005 (0.998, 0.987-1.027); the server CPU per request is equal for h1/h2c
(7.37/7.37, 0.99/0.99, 1.29/1.29 us). The absolute form costs 2.6% by req/s (ratio of medians
0.974, same-round 0.974, 0.971-0.984; all seven rounds below 1) and +1.5% CPU per request
(12.82 → 13.01 us), while the origin control on the same harness is 1.005/0.998 (12.77 → 12.84 us)
— the split and one allocation, on a rare path. cur/base drift (later work, not A200): keep-alive
0.924, pipelined 1.236, h2c 0.925, HTTP/3 1.182, origin control 1.013, absolute form 0.994.

Hygiene: 126/126 rows, no failed or zero-rate row, no retry; quiet.state present and fit-llm
inactive before/after every row, qwen4 active, strata 0.0-5.0 ms/s except two rows where the
strata process set changed (an exit/restart; the negative is the exited processes' accumulated
CPU), 6 rows CONTENDED by the fixed rule (other 71.9-594.9 ms/s; the external qwen4 helpers),
none CONTENDED_lost; load 3.86-5.64 (the benchmark's own). The reported window is the second; a
trial window (125/126, one `AddrInUse` row from an h2load ephemeral port colliding with the
server port, a broken strata sum) is kept locally and not pooled. No production change;
optimized: checked, no further pass. Report: [report.md](../bench/results/http-targets-2026-12-16/report.md).

## A client response's server chain over TLS, the refused-certificate path (M15-T43, 2026-12-16)

The row (ADR-193, akit A277) was benchmarked plaintext (2026-11-29: `client-bench` h1/h2, epoll/
io_uring, 0.998-1.005x); its left said the A/B is plaintext, where a response clones an `Option`,
while over TLS it clones an `Arc` per response, not measured on its own. Both measured now: base
`932474df2` (the tree ADR-193 was written against, not main) against feat `d299b1823` (on main),
the same `client-bench.rs` in both trees plus a TLS mode (`AKIO_CLIENT_TLS=1`: self-signed ECDSA
P-256 cert for localhost, `Tls::server` in-process, `Client::with_tls` for h1, `H2Client::dial_blocking`
with ALPN h2 for h2; TLS 1.3, default suites, no tickets/early data, the handshake in the
unmeasured warm-up; plaintext default unchanged), 4 rounds x 8 combinations (h1/h2 x epoll/uring x
plaintext/TLS) = 64 rows, short per-row processes with the resumable split driver, one quiet
window; 14 of 64 rows contended (other 85-19,792 ms/s, an external session) and excluded. Per-round
feat/base medians (n=2-4): plaintext h1 epoll **1.0039**, h1 io_uring **0.9565**, h2 epoll
**0.9993**, h2 io_uring **0.9927**; TLS h1 epoll **0.9985**, h1 io_uring **1.0097**, h2 epoll
**0.9963**, h2 io_uring **0.9355**; CPU ns/req 0.991-1.015. The `Arc` clone per response is not
visible over TLS (three TLS cells 0.996-1.010); the two cells away from 1 — plaintext h1 io_uring
0.9565 (n=3) and TLS h2 io_uring 0.9355 (n=2) — are reported, not attributed; no measured win, no production change. Not measured: the refused-certificate path
(`RefusedCertificate`, `ClientError::Tls`, a pin mismatch, a refused OCSP staple -- every handshake
here succeeds); TLS 1.2, kTLS, resumption/0-RTT, post-quantum, client certs, other suites/certs and
servers; large responses; HTTP/3/WebSocket/proxies. Report:
`bench/results/akio-client-chain-tls-2026-12-16/report.md`.

## akio-media for akit's streaming roles: RTMP start deadline and preamble, RTMP client counters and state hook, SRT push hooks, HLS of two formats, WHEP play wait (M15-T44, 2026-12-17)

Same-run A/B on the quiet host, one quiet window resumed after external interference: base
`90815d1e` (the tree before the batch), feat `d92490d83` (the batch tip, in main), cur the
branch tree (main `7eb0e71a1` + this harness; runner `74d6a1c56`). The batch: A265, A263, A297,
A298, A266, A267, A295, A264. The base-compatible harness (`media-roles-server`/`-bench`) is
the same source in every tree; the new-API harness (`media-roles-feat-server`/`-bench`) is
feat/cur only because base lacks the fields (`RtmpConfig`
`start_timeout`/`max_message_bytes`, `RtmpClientConfig` `on_state`/`stats`/`tls`, `HlsConfig`
`prefix`/`formats`, `WhipConfig` `play_wait`/`max_play_waiters`, `RtspConfig`
`on_request`/`idle_timeout`, SRT `push_with`/hooks, `mp4::Prober`) — the one harness
difference. 12 scenarios × the trees each runs on × 7 rounds, server CPUs 0-3 and load 4-11,
in-process 2-9, 2 s loads (the sans-io MP4 probe is a 200,000-probe count row), warm-up
unmeasured, one short process per row under a resumable driver. Scenarios: RTMP fan-out to 100
players (source 2,000/s; delivered packets/s, server CPU/packet), RTMP push (unpaced; hub
messages/s, load CPU/message), SRT push (unpaced; SRT packets/s, load CPU/packet), HLS root
(`ts`) and HLS `/hls` (`ts`+`fmp4`, feat/cur), RTSP DESCRIBE default and `on_request` set
(feat/cur), RTMP publish starts (start deadline armed), WHEP offers live and `play_wait`
(feat/cur), RTMPS push over TLS (feat/cur, both ends in one process), MP4 Prober (feat/cur).
The first part reached 102 rows and was stopped by the external `ha-ws-run`/`gcannon`
containers (46 CONTENDED rows, kept in raw and excluded); the resumed window ran the remaining
115 rows clean. 217/217 rows, 0 failed/zero-rate, 0 retries, 171 clean, 0 CONTENDED_lost,
n per cell 4-7 (min 4; no rerun); quiet.state present and fit-llm inactive before/after every
row, qwen4 inactive in the first 102 and active in the resumed 115, strata 0.0-4.0 ms/s, clean
other 0.0-44.4 ms/s. Rows and logs: [raw/rows.tsv](../bench/results/media-roles-2026-12-16/raw/rows.tsv).

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---:|---|
| RTMP fan-out, 100 players (delivered packets/s) | 6/4/7 | 199,973 (199,849-200,013) | 199,987 (199,982-199,998) | 199,978 (199,958-200,000) | 1.000 | 1.000 (1.000-1.001) | 1.000 | 1.000 (1.000-1.001) | 4.90 / 4.95 / 4.90 |
| RTMP push send rate (messages/s in the server hub) | 6/6/6 | 228,320 (226,727-231,107) | 228,208 (227,595-229,631) | 229,288 (228,251-230,371) | 1.000 | 1.003 (0.996-1.006) | 1.004 | 1.007 (0.988-1.012) | 4.38 / 4.38 / 4.36 |
| SRT push (SRT packets sent/s) | 4/5/6 | 88,500 (85,128-94,695) | 92,677 (81,405-94,486) | 87,306 (79,093-95,690) | 1.047 | 0.986 (0.928-1.089) | 0.987 | 1.015 (0.945-1.124) | 13.36 / 12.68 / 13.35 |
| HLS playlist+segment requests/s (root, ts) | 7/6/4 | 94,454 (91,622-99,424) | 94,170 (92,040-98,978) | 98,703 (96,205-99,974) | 0.997 | 0.992 (0.980-0.999) | 1.045 | 1.020 (0.985-1.044) | 10.59 / 10.62 / 9.78 |
| RTSP DESCRIBE requests/s (default config) | 4/5/7 | 105,754 (104,954-107,509) | 102,005 (96,847-105,239) | 107,229 (100,485-108,963) | 0.965 | 0.945 (0.923-1.001) | 1.014 | 0.984 (0.956-1.016) | 9.55 / 9.85 / 9.37 |
| RTMP publish starts/s (start deadline armed) | 6/6/5 | 3,680 (3,666-3,682) | 3,680 (3,673-3,685) | 3,672 (3,665-3,681) | 1.000 | 1.001 (0.997-1.003) | 0.998 | 0.997 (0.995-1.003) | 161.66 / 158.98 / 137.77 |
| WHEP offers/s (publisher live) | 6/5/6 | 155,956 (150,483-159,564) | 158,000 (150,368-159,277) | 157,805 (151,596-162,280) | 1.013 | 1.000 (0.980-1.043) | 1.012 | 1.012 (0.950-1.062) | 20.12 / 19.87 / 19.64 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |
|---|---:|---:|---:|---:|---|---:|---|
| HLS playlist+segment requests/s (/hls, ts+fmp4) | 4/5 | 102,821 (101,279-103,965) | 103,377 (97,488-103,487) | 1.005 | 1.004 (0.993-1.021) | 9.75 / 9.47 |
| WHEP offers/s (play_wait, publisher after 1.5 s) | 7/6 | 80,026 (76,013-82,301) | 80,282 (79,606-82,362) | 1.003 | 1.002 (0.978-1.063) | 19.78 / 19.27 |
| RTSP DESCRIBE requests/s (on_request set) | 6/6 | 106,380 (103,186-106,666) | 105,630 (99,576-108,930) | 0.993 | 1.005 (0.936-1.030) | 9.49 / 9.52 |
| RTMPS push over TLS (messages/s, CPU both ends) | 4/6 | 221,864 (221,047-222,320) | 213,137 (212,493-214,035) | 0.961 | 0.960 (0.956-0.966) | 8.65 / 11.06 |
| MP4 probe (probes/s, CPU in-process) | 5/5 | 813,021 (805,746-817,204) | 803,487 (791,045-828,276) | 0.988 | 0.995 (0.971-1.019) | 1.20 / 1.20 |

Rates are units/s: delivered packets, hub messages, SRT packets, HTTP requests, DESCRIBE
requests, publish starts, WHEP 201s, RTMPS hub messages (both ends), MP4 probes. CPU us/unit is
the server process's CPU for fan-out / HLS / RTSP / RTMP start / WHEP, the load process's CPU
for RTMP push / SRT push / RTMPS (both ends) and MP4 (this process's threads). Medians and
ratios use the clean rows; n is the clean rows per cell; the 46 CONTENDED rows are excluded.

The left's fan-out, push and HLS rows show no measurable cost: fan-out 1.000 (same-round 1.000,
1.000-1.001; CPU 4.90/4.95 us/packet), push 1.000 (1.003, 0.996-1.006; 4.38/4.38), HLS root
0.997 (0.992, 0.980-0.999; 10.59/10.62), HLS prefix+formats feat/cur 1.005 (1.004, 0.993-1.021;
9.75/9.47). SRT push is noise-bound by its unpaced rate: 1.047 by the ratio of medians but
0.986 (0.928-1.089) by the same-round median, cur/base 0.987 (1.015, 0.945-1.124), CPU
13.36/12.68. The RTSP default path is the one measured cost: 0.965 by the ratio of medians,
0.945 (0.923-1.001) same-round, CPU 9.55 → 9.85 us/request (+3%), cur/base 1.014; the
per-request `on_request` check and query handling are visible at ~100k DESCRIBE/s, and the
`on_request`-set row (both feat and cur have it) is 0.993 (1.005, 0.936-1.030; 9.49/9.52).
RTMP start 1.000 (1.001, 0.997-1.003; 161.66/158.98; the timer never fired), WHEP offers 1.013
(1.000, 0.980-1.043; 20.12/19.87), WHEP wait feat/cur 1.003 (1.002, 0.978-1.063; wait-max
998.73 ms). RTMPS feat/cur 0.961 (0.960, 0.956-0.966; CPU 8.65/11.06 both ends) and MP4
feat/cur 0.988 (0.995, 0.971-1.019; 813,021 probes/s, 1.20 us/probe, 52 reads and 1,182 read
bytes per probe on the 7,040,852-byte, 86,401-sample file vs 1,038.0 us full parse) are
feat/cur-only; their difference is later cur drift, not the batch. cur/base drift (later work):
fan-out 1.000, push 1.004, SRT 0.987, HLS root 1.045, RTSP 1.014, start 0.998, WHEP 1.012.
No production change; optimized: checked, no further pass.

Hygiene: 217/217 rows, no failed or zero-rate row, no retry; 46 CONTENDED rows (all in the
first 102-row part, other 72.7-15,590.7 ms/s; `ha-ws-run`/`gcannon`), 0 CONTENDED_lost, 171
clean rows, n 4-7 per cell; quiet.state present and fit-llm inactive before/after every row,
qwen4 inactive in the first 102 and active in the resumed 115, strata 0.0-4.0 ms/s; clean other
0.0-44.4 ms/s. The first part's 102 rows with 46 CONTENDED are kept in raw and excluded; the
reported window is the resumed run. Services restored, `/root/t44` cleaned, df 50G after the
clean. Report: [report.md](../bench/results/media-roles-2026-12-16/report.md).

## The hub tells when a stream's slot is free (M15-T45, 2026-12-17)

`hub-bench` (new example, akio-media): publish a stream path and drop its publisher, one publish +
one removal per cycle over 1024 rotating paths, 1 s, CPUs 2-9. base `59b5b1ef2^` (the tree the
hook was written against, not main) vs feat `59b5b1ef2` (ADR-198, akit A312; main's hub.rs is the
same — only the ADR number in comments changed later), the same harness file except the base's
`hook` mode (base has no `on_stream_removed`), 4 rounds, short per-row processes, one quiet
window; 1 of 12 rows contended and excluded. base cycles 4,870,658/s (4,855,815-4,889,173, n=3),
feat cycles 4,808,156/s (4,615,200-4,815,710), feat with the hook set 4,767,950/s
(4,751,764-4,812,720): per-round cycles feat/base **0.9887** (0.9440-0.9912, n=3); hook / unset
**0.9943** (0.9889-1.0350, n=4), the hook called exactly once per removal (its count = cycles; the `per_s` column is cycles ÷ elapsed at 1 s + one cycle, one below the count). The
unset-hook check and the `bool` the removal returns are free within the noise; the hook is ~0.6%
of a cycle. No production change; nothing to optimise. Not measured: the other removal triggers
(the last waiting subscriber, the timer), fan-out and packets, a heavier hook (the callback's own
work), lock contention, many threads/hubs, max_streams and the refused-publish path, the
akio-media server paths around the hub. Report: `bench/results/akio-hub-slot-2026-12-17/report.md`.

## One job of an instance pool stopped alone (`JobHandle`, M15-T50, 2026-12-17)

Measured on the quiet host (`gpu51`, Ryzen 7 7800X3D, Linux 7.0) in one `quiet.sh` window
(2026-12-17 14:42:47-14:45:07 local / 06:42:47-06:45:07 UTC): **base** = `2d7698620` (the
parent of `bf36e27d7`, before ADR-218), **feat** = `fabefd7a9` (the ADR-218 batch tip, in
main), **cur** = the branch tree (main `efbb5f58c` + this harness; runner `0b90aa094`). None of
the three is called `main`. The base-compatible harness (`wasm_pool_common` + `wasm-pool-bench`)
runs in base, feat and cur; the new-API harness (`wasm-pool-job-bench`) runs in feat and cur
only because base lacks `JobHandle`, `JobError::Interrupted` and `PoolStats::withdrawn` (the one
harness difference). Both install the counting global allocator. Six scenarios × tree sets × 7
rounds, rotating order, pinned to CPUs 2-9, 2 s windows (`pool`, `pool-busy`, `stop-run`) and
count rows (`accept` / `queue-hold` 524,288 jobs, `stop-queue` 4,096 queued / 2,048 withdrawn
from the back):

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| fit headers through a 1-instance pool (calls/s) | 7/7/7 | 90,737 (87,960-91,162) | 91,393 (89,855-92,665) | 93,378 (92,277-94,752) | 1.007 | 1.013 (1.002-1.022) | 1.029 | 1.035 (1.024-1.050) | 14.29 / 14.24 / 13.84 |
| fit headers, 8 in flight, 1 instance (calls/s) | 7/7/7 | 160,116 (157,440-163,336) | 163,549 (158,275-164,956) | 168,284 (162,582-169,357) | 1.021 | 1.010 (0.990-1.048) | 1.051 | 1.040 (0.998-1.069) | 8.70 / 8.64 / 8.43 |
| accept path, one held instance (accepts/s) | 7/6/7 | 20,163,830 (19,432,402-20,532,374) | 11,635,266 (11,367,379-11,843,061) | 11,600,390 (11,407,910-11,912,358) | 0.577 | 0.576 (0.568-0.609) | 0.575 | 0.576 (0.556-0.613) | 0.04 / 0.06 / 0.08 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |
|---|---:|---:|---:|---:|---|---|
| accept + held JobHandles (accepts/s) | 7/7 | 10,796,587 (10,565,087-11,066,366) | 10,762,055 (10,039,215-10,852,032) | 0.997 | 0.993 (0.930-1.023) | 0.08 / 0.08 |
| running job interrupted beside a witness (stops/s) | 6/6 | 40,673 (39,223-42,555) | 46,742 (46,475-46,956) | 1.149 | 1.141 (1.103-1.191) | 31.66 / 27.86 |
| queued jobs withdrawn from the back (withdrawals/s) | 7/7 | 871,305 (830,116-901,597) | 874,192 (852,664-889,016) | 1.003 | 0.994 (0.970-1.071) | 0.00 / 0.00 |

Fit's `headers` pool hand-off shows no measurable cost from ADR-218: `pool` feat/base 1.007
(same-round 1.013, 1.002-1.022; CPU 14.29/14.24 us/call) and `pool-busy` 1.021 (1.010,
0.990-1.048; CPU 8.70/8.64); cur is +2.9% / +5.1% faster (`cur/base` 1.029 / 1.051; CPU
13.84/8.43) from M15-T11's wasm optimizations (cur drift, not ADR-218). Bare `accept` isolates
ADR-218's per-job cost: feat/base 0.577 (same-round 0.576, 0.568-0.609; 20,163,830 → 11,635,266
accepts/s, ~+36 ns/accept), live heap **40.0 → 80.0 B/job** (+16 B in `Queued` for `id` +
`InterruptHandle` and +24 B heap `Arc<AtomicBool>`) and **1.00 → 2.00 allocs/job**; that ~36 ns
is ~0.3-0.6% of a ~6-11 us guest call and invisible in `pool`/`pool-busy`. Holding every
`JobHandle` (`queue-hold`, feat/cur) adds 0 extra heap allocations (80.0 B/job, 2.00 allocs/job,
`size_of::<JobHandle>() == 32` B inline). `stop-run` (feat/cur) runs at 40,673 / 46,742 stops/s
(stop latency p50 17.98/15.04, p99 21.38/18.34, max 273.17/172.48 us; cur +14.9% from M15-T11's
faster instance remake on each trap, `traps == remade`). `stop-queue` (feat/cur) withdraws the
last 2,048 of 4,096 queued jobs at 871,305 / 874,192 withdrawals/s (p50 1.13/1.12, p99 1.45/1.45,
max 5.59/6.02 us; CPU 0.00/0.00 us/unit because 2,048 withdrawals finish in ~2.35 ms, under one
10 ms tick). No production change; optimized: checked, no further pass.

Measures the job-cancellation cost in `akio-wasm`.

Hygiene: 105/105 rows, 0 failed/zero-rate rows, 0 retries, 0 errors; 3 CONTENDED rows excluded
(`r=2 feat stop-run` other 367.5 ms/s, `r=7 feat accept` other 161.3 ms/s, `r=7 cur stop-run`
strata 13,915.6 ms/s), 0 CONTENDED_lost, 102 clean rows, clean n 6-7/cell; quiet.state present
and fit-llm inactive before/after every row, qwen4 active, clean other 0.0-20.6 ms/s, clean
non-neg strata 0.0-4.5 ms/s (one clean row `r=3 cur pool` had strata -12,820.1 ms/s from a
strata process exit, other 8.4 ms/s). Services restored, `/root/t50` cleaned, df 49G after clean.
Report: [report.md](../bench/results/wasm-jobhandle-2026-12-17/report.md).

## RSA encryption with OAEP against OpenSSL and Go (M15-T46, 2026-12-17)

`rsa-oaep-bench` (`crates/akio-crypto/examples/rsa-oaep-bench.rs`, akio `81cb26231`) against
OpenSSL 3.0.13 `libcrypto` (`EVP_PKEY_encrypt`/`decrypt` with `RSA_PKCS1_OAEP_PADDING`,
`PEM_read_bio_PUBKEY`) and Go 1.27.4 `crypto/rsa` (`rsa.EncryptOAEP`/`DecryptOAEP`,
`GOMAXPROCS(1)`, what `fit`'s MySQL client uses) on the quiet host (AMD Ryzen 7 7800X3D,
AVX-512 IFMA, SHA-NI), CPUs 2–9, 500 ms/row, 5 rounds × 31 rows = 155 rows in one `quiet.sh`
window; 19 contended rows (`other_ms_s > 50`) kept in raw and excluded, 136 valid rows, 0 lost,
`n = 3–5` per cell, valid load 0.42–1.12, other 0.0–39.7 ms/s, engine 0.0 ms/s. Same PKCS#8 test
keys (`rsa2048_test_key.pem`, `rsa4096_test_key.pem`, `e = 65537`), 32-byte payload, empty
label; all three passed `--check` against Go 1.27 ciphertexts (`tests/data/go_rsa_oaep.txt`) and
matched `spki_pem_sha256` byte for byte.

| Case | akio ops/s (µs) | OpenSSL 3.0.13 ops/s (µs) | Go 1.27.4 ops/s (µs) | akio / OpenSSL | akio / Go |
|---|---:|---:|---:|---:|---:|
| `rsa2048_enc_sha1` | 158,681.7 (6.3 µs) | 71,262.7 (14.0 µs) | 43,580.4 (22.9 µs) | **2.23×** | **3.63×** |
| `rsa2048_enc_sha256` | 165,244.2 (6.1 µs) | 72,942.9 (13.7 µs) | 44,275.8 (22.6 µs) | **2.26×** | **3.72×** |
| `rsa2048_dec_sha1` | 5,464.7 (183.0 µs) | 5,058.7 (197.7 µs) | 1,413.0 (707.7 µs) | **1.08×** | **3.86×** |
| `rsa2048_dec_sha256` | 5,469.9 (182.8 µs) | 5,066.7 (197.4 µs) | 1,421.8 (703.3 µs) | **1.08×** | **3.86×** |
| `rsa4096_enc_sha1` | 56,760.9 (17.6 µs) | 21,052.4 (47.5 µs) | 6,204.7 (161.2 µs) | **2.70×** | **9.14×** |
| `rsa4096_enc_sha256` | 58,460.7 (17.1 µs) | 21,340.7 (46.9 µs) | 6,229.2 (160.5 µs) | **2.74×** | **9.38×** |
| `rsa4096_dec_sha1` | 899.2 (1,112.1 µs) | 846.7 (1,181.2 µs) | 236.8 (4,222.8 µs) | **1.06×** | **3.80×** |
| `rsa4096_dec_sha256` | 900.0 (1,111.1 µs) | 847.0 (1,180.6 µs) | 236.6 (4,226.7 µs) | **1.06×** | **3.80×** |
| `rsa2048_pem_enc_sha1` (MySQL full-auth) | 116,783.1 (8.6 µs) | 4,902.0 (204.0 µs) | 40,326.9 (24.8 µs) | **23.86×** | **2.90×** |

Ratios are same-round medians (`n = 3–5`). Against `akio-crypto`'s own PKCS#1 v1.5 baselines on
the same keys (`rsa2048_verify_sha256` 201,216.4/s / 5.0 µs, `rsa2048_sign_sha256` 5,504.9/s /
181.7 µs, `rsa4096_verify_sha256` 65,126.1/s / 15.4 µs, `rsa4096_sign_sha256` 902.6/s /
1,107.9 µs), prepared OAEP encryption runs at 0.79–0.82× verify at 2048 bits and 0.87–0.90× at
4096 bits, and OAEP decryption runs at 0.99–1.00× sign. `akio` leads both references on every
row; no production code change. Not measured: 3072/8192-bit keys, non-65537 exponents,
SHA-224/384/512, non-empty labels, empty/max-length payloads, PKCS#1 PEM or `from_spki_der`
alone, error/rejection paths, first-call blinding init, non-IFMA/aarch64 CPUs, multi-threaded
blinding mutex contention, full MySQL I/O. Report:
[report.md](../bench/results/rsa-oaep-2026-12-17/report.md).

## `akio-socks` tunnels pass half-close on; early data forwarded on upstream open (M15-T47, 2026-12-17)

Measured on the quiet host (`gpu51`, Ryzen 7 7800X3D, Linux 7.0) in one `quiet.sh` window
(2026-12-17 16:41:28-16:50:47 local / 08:41:28-08:50:47 UTC): **base** = `575ab8fe0`
(`ddeac74cd^`, right before ADR-191 phase 3 / A312), **feat** = `ddeac74cd`, **cur** = the
branch tree (main `ec09a8f2e` + this harness; runner `795e69c6f`). None of the three is called
`main`. Zero harness source difference across trees: `socks-halfclose-bench` (default System
allocator) runs `bulk` (8 clients × 256 KiB upload, 2 s), `echo` (32 clients × 64 B round trips,
2 s) and `halfclose` (feat/cur only: 2,000 tunnels sending pipelined handshake + 64 B early
payload + `shutdown(Write)` before reading reply, answered in `on_eof`); `socks-halfclose-mem`
(separate counting-allocator binary) measures 2,000 idle tunnels (RSS, live heap, allocations).
2 proxy I/O threads over loopback, CPUs 2-9, 5 rounds, 330/330 rows (293 clean, 37 CONTENDED
excluded, 0 CONTENDED_lost, 0 failed/retries/errors, clean n 2-5/cell):

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU (s/GB or us/rt) base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| SOCKS5 bulk, work stealing (Gbit/s) | 5/4/3 | 64.36 (63.62-65.72) | 64.89 (63.68-65.95) | 63.52 (62.61-64.39) | 1.008 | 1.014 (0.969-1.027) | 0.987 | 0.983 (0.975-0.987) | 0.442 / 0.444 / 0.450 |
| SOCKS5 bulk, event loops (Gbit/s) | 4/5/4 | 63.81 (63.59-64.38) | 63.70 (63.40-65.31) | 63.87 (62.98-65.03) | 0.998 | 0.996 (0.988-1.027) | 1.001 | 1.008 (0.998-1.018) | 0.449 / 0.449 / 0.447 |
| SOCKS5 bulk, io_uring (Gbit/s) | 2/5/5 | 34.87 (34.75-34.99) | 34.80 (34.25-35.81) | 35.12 (34.44-36.22) | 0.998 | 1.007 (0.991-1.023) | 1.007 | 1.020 (1.006-1.035) | 0.810 / 0.818 / 0.812 |
| SOCKS5 64 B echo, work stealing (rt/s) | 5/5/5 | 182,916 (182,218-185,679) | 182,945 (181,727-187,053) | 183,531 (182,938-187,082) | 1.000 | 1.000 (0.990-1.007) | 1.003 | 1.004 (1.002-1.009) | 24.85 / 24.95 / 24.59 |
| SOCKS5 64 B echo, event loops (rt/s) | 5/5/5 | 189,171 (187,964-194,572) | 191,032 (189,471-196,245) | 191,066 (189,530-193,048) | 1.010 | 1.009 (1.004-1.016) | 1.010 | 1.004 (0.992-1.017) | 23.76 / 23.66 / 23.55 |
| SOCKS5 64 B echo, io_uring (rt/s) | 5/5/5 | 205,064 (203,380-209,858) | 204,758 (203,696-208,736) | 203,304 (202,360-209,385) | 0.999 | 1.002 (0.995-1.004) | 0.991 | 0.997 (0.991-0.999) | 23.20 / 23.32 / 23.28 |
| HTTP CONNECT bulk, work stealing (Gbit/s) | 5/5/5 | 65.00 (63.76-65.85) | 64.98 (63.01-66.71) | 64.18 (63.96-64.76) | 1.000 | 1.013 (0.957-1.016) | 0.987 | 0.986 (0.975-1.015) | 0.438 / 0.435 / 0.446 |
| HTTP CONNECT bulk, event loops (Gbit/s) | 5/5/5 | 65.01 (63.75-66.66) | 64.88 (63.69-65.47) | 65.26 (64.74-66.43) | 0.998 | 0.993 (0.973-1.000) | 1.004 | 1.002 (0.991-1.016) | 0.434 / 0.437 / 0.433 |
| HTTP CONNECT bulk, io_uring (Gbit/s) | 5/5/5 | 35.04 (34.49-35.88) | 34.91 (34.37-35.34) | 35.75 (34.56-36.09) | 0.996 | 0.996 (0.985-0.997) | 1.020 | 1.023 (0.982-1.030) | 0.810 / 0.814 / 0.794 |
| HTTP CONNECT 64 B echo, work stealing (rt/s) | 5/5/5 | 182,274 (181,349-186,105) | 182,179 (181,346-185,630) | 183,416 (182,172-186,817) | 0.999 | 0.999 (0.997-1.003) | 1.006 | 1.004 (0.999-1.011) | 24.93 / 24.93 / 24.65 |
| HTTP CONNECT 64 B echo, event loops (rt/s) | 5/5/5 | 188,843 (188,502-191,375) | 189,351 (188,126-192,995) | 190,586 (188,692-192,864) | 1.003 | 1.000 (0.998-1.022) | 1.009 | 1.006 (0.996-1.021) | 23.67 / 23.85 / 23.64 |
| HTTP CONNECT 64 B echo, io_uring (rt/s) | 5/5/5 | 203,959 (202,464-206,775) | 203,172 (202,526-207,398) | 202,236 (201,218-205,074) | 0.996 | 0.997 (0.982-1.022) | 0.992 | 0.992 (0.977-1.003) | 23.44 / 23.48 / 23.42 |

| Scenario | n (base/feat/cur) | RSS B/tunnel base / feat / cur | RSS feat-base (B) | Heap B/tunnel base / feat / cur | Heap feat-base (B) | Allocs/tunnel base / feat / cur |
|---|---:|---|---:|---|---:|---|
| SOCKS5 memory, work stealing (2,000 tunnels) | 5/4/5 | 3,910 / 3,957 / 3,908 | +47 | 3,692.7 / 3,740.4 / 3,718.0 | +47.7 | 27.90 / 27.90 / 23.36 |
| SOCKS5 memory, event loops (2,000 tunnels) | 5/5/5 | 3,734 / 3,781 / 3,703 | +47 | 3,458.8 / 3,506.9 / 3,494.5 | +48.1 | 19.03 / 19.03 / 15.03 |
| SOCKS5 memory, io_uring (2,000 tunnels) | 4/5/5 | 3,962 / 4,010 / 3,844 | +48 | 3,773.7 / 3,819.3 / 3,687.9 | +45.7 | 26.36 / 26.34 / 21.89 |
| HTTP CONNECT memory, work stealing (2,000 tunnels) | 4/4/4 | 4,231 / 4,262 / 4,081 | +31 | 3,949.4 / 3,973.4 / 3,862.9 | +24.0 | 35.23 / 35.20 / 30.49 |
| HTTP CONNECT memory, event loops (2,000 tunnels) | 5/5/5 | 4,047 / 4,080 / 3,850 | +33 | 3,714.6 / 3,738.9 / 3,606.0 | +24.3 | 26.03 / 26.03 / 22.03 |
| HTTP CONNECT memory, io_uring (2,000 tunnels) | 4/5/5 | 4,228 / 4,256 / 4,078 | +28 | 3,989.4 / 4,011.2 / 3,789.5 | +21.8 | 33.57 / 33.53 / 29.04 |

| Scenario (new behavior; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/tunnel feat / cur |
|---|---:|---:|---:|---:|---|---|
| SOCKS5 early+half-close, work stealing (tunnels/s) | 3/2 | 23,659 (23,615-23,718) | 23,996 (23,986-24,005) | 1.014 | 1.015 (1.015-1.015) | 105.00 / 107.50 |
| SOCKS5 early+half-close, event loops (tunnels/s) | 3/4 | 23,146 (23,051-23,155) | 23,530 (23,493-23,635) | 1.017 | 1.019 (1.017-1.021) | 105.00 / 100.00 |
| SOCKS5 early+half-close, io_uring (tunnels/s) | 3/4 | 26,057 (26,021-26,185) | 26,330 (26,262-26,495) | 1.010 | 1.010 (1.003-1.013) | 95.00 / 95.00 |
| HTTP CONNECT early+half-close, work stealing (tunnels/s) | 3/3 | 30,497 (29,282-31,781) | 25,552 (25,472-25,633) | 0.838 | 0.821 (0.807-0.835) | 95.00 / 95.00 |
| HTTP CONNECT early+half-close, event loops (tunnels/s) | 3/3 | 30,985 (30,764-31,168) | 24,979 (24,892-25,472) | 0.806 | 0.802 (0.799-0.806) | 90.00 / 95.00 |
| HTTP CONNECT early+half-close, io_uring (tunnels/s) | 3/3 | 35,239 (34,683-35,593) | 28,096 (27,768-28,335) | 0.797 | 0.789 (0.788-0.789) | 75.00 / 90.00 |

All 12 SOCKS5 and HTTP `CONNECT` bulk and 64 B echo cells show no measurable cost from
`ddeac74cd` (`feat/base` 0.996-1.010, CPU within ~1%; `cur/base` 0.987-1.020). Per idle tunnel,
`Slot` grew by +48 B (`early: Mutex<Early>` + `half_close: bool`), giving +47-48 B RSS
(+45.7-48.1 B heap) on SOCKS5 and +28-33 B RSS (+21.8-24.3 B heap, offset by removing
`Tunnel::pending: Vec<u8>`) on HTTP `CONNECT`, with 0 extra allocations; in `cur`, RSS is below
`base` on all 6 cells and live heap is below `feat` on all 6 cells (below `base` on 4 of 6;
SOCKS5 ws +25.3 B and el +35.7 B remain above `base`). On the new early-data + half-close rows (feat/cur only,
0 errors), SOCKS5 runs at 23.1k-26.3k tunnels/s (`cur/feat` 1.010-1.017) and HTTP `CONNECT` at
30.5k-35.2k on `feat` vs 25.0k-28.1k on `cur` (later `cur` drift). No production change;
optimized: checked, no further pass. Services restored, `/root/t47` cleaned, df 49G. Report:
[report.md](../bench/results/socks-halfclose-2026-12-17/report.md).

## `Expect: 100-continue` in the HTTP/1 client and ordered server `100 Continue` (M15-T49, 2026-12-17)

ADR-209 (akit A332, `915182c53` + `6c62a3566`) measured on `gpu51` (AMD Ryzen 7 7800X3D, Linux
`7.0.0-44-generic`, `rustc 1.100.0`) in one `quiet.sh` window (`17:58:20–18:03:18` local), CPUs
2–9, loopback TCP, 2 client + 2 server epoll threads, 7 rounds × 20 rows = 140 rows (3 `CONTENDED`
excluded, 137 clean, 0 `CONTENDED_lost`, 0 errors, `n = 6–7` per cell; clean `other`
`0.0–30.4 ms/s`, non-negative `strata` `0.0–4.3 ms/s`). Same-run A/B of `base` (`54b9c44ff`,
`915182c53^`), `feat` (`6c62a3566`), and `cur` (`67e07105d`, `c50b6bf92` + harness) using
identical `expect-continue-bench.rs`, plus `feat` vs `cur` on the new ADR-209 APIs using
`expect-continue-feat-bench.rs`:

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base (paired) | cur/base (paired) | CPU µs/req (b / f / c) |
|---|---:|---:|---:|---:|---:|---:|---|
| Client GET /plaintext, no Expect (req/s) | 7/6/7 | 297,792 | 294,925 | 295,129 | 0.990 (0.998) | 0.991 (0.996) | 12.76 / 12.75 / 12.67 |
| Client POST /echo 1 KiB, no Expect (req/s) | 7/7/7 | 275,922 | 273,988 | 273,593 | 0.993 (0.994) | 0.992 (1.002) | 13.37 / 13.45 / 13.29 |
| Client POST /stream 1 KiB, no Expect (req/s) | 7/7/7 | 275,558 | 270,763 | 272,412 | 0.983 (0.982) | 0.989 (0.984) | 13.44 / 13.61 / 13.43 |
| Raw client POST /echo 1 KiB + Expect: 100-continue (req/s) | 7/7/7 | 170,339 | 170,406 | 173,770 | 1.000 (0.996) | 1.020 (1.019) | 25.69 / 25.69 / 25.24 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat (paired) | CPU µs/req (f / c) |
|---|---:|---:|---:|---:|---|
| Client + buffered server Expect: 100-continue 1 KiB (req/s) | 7/6 | 155,899 | 154,998 | 0.994 (1.001) | 25.12 / 25.13 |
| Client + Streaming handler Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,062 | 154,934 | 0.999 (0.996) | 25.24 / 25.16 |
| Client + detached Streaming Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,067 | 154,696 | 0.998 (1.000) | 25.27 / 25.27 |
| Client + Streaming early 417 reject, 64 KiB skipped (req/s) | 7/6 | 42,908 | 42,517 | 0.991 (0.989) | 60.00 / 65.00 |

Routing `100 Continue` through its own response position slot adds zero measurable cost
(`server-expect-buf` `feat/base` `1.000`, CPU `25.69 / 25.69 µs/req`; `cur` `+2.0%` / `-1.8%` CPU
from later HTTP/1 & runtime improvements). Non-`Expect` fast paths show no sustained cost
(same-round ratios cross `1.000` on all three; `cur` CPU is equal to or below `base` on all three:
`-0.75%`, `-0.64%`, `-0.04%`). Streaming (`154,934 req/s`) and detached streaming
(`154,696 req/s`) `100 Continue` match buffered (`154,998 req/s`) within `0.2%`, and early `417`
rejection (`42,517 req/s`, fresh connection per reject; CPU quantized to `5 µs/req` `getrusage`
ticks across ~47 ms) skipped all `65,536 B` of body (`server-body-bytes=0` on `14/14` rows). No
production code change. Not measured: timeout fallback sending the body, `307` redirect carrying
the held body, pipelined responses ahead of `100 Continue`, suspended (`ctx.suspend()`) streaming
handlers, TLS/`io_uring`/event-loops, HTTP/2, streamed client bodies, other sizes/concurrencies/CPUs,
real networks. Report: [report.md](../bench/results/expect-continue-2026-12-17/report.md).

## Event-loop memory optimization follow-up: 64/80 B `LoopConn`, `LIVE_MIN_INC = 16`, compact `Params` (M15-T55, 2026-12-17)

Follow-up of ADR-233 (`akio-epoll` `LoopConn`/`Slot` 136 → 64 B, `akio-uring` `LoopConn`/`Slot`
160 → 80 B + incremental `BufGroup` floor 64 → 16 on Linux 6.12+, `akio-http` crate-private
`Params` 136 → 56 B / `Ranges` 80 → 40 B; zero public API changes). Same-run A/B on `gpu51`
(AMD Ryzen 7 7800X3D, Linux `7.0.0-44-generic`, `rustc 1.100.0`) comparing `base` (`c2e27e561`)
vs `opt` (`3b8106007`) in one `quiet.sh` window (`2026-12-18 00:17:40–00:22:34` local), 8 server
event loops on CPUs `0-3,8-11`, identical `base` load client on CPUs `4-7,12-15`, 5 rounds × 12
scenarios × 2 trees = 120 rows (2 `CONTENDED` excluded, 118 clean, 0 `CONTENDED_lost`, 0 errors,
`n = 4–5` per cell):

| Scenario | n (base/opt) | base (req/s) | opt (req/s) | opt/base (paired) | base / opt RssAnon (KiB) | delta RssAnon |
|---|---:|---:|---:|---:|---|---:|
| `io_uring` idle 16k conns | 5/5 | — | — | — | 22,472 / 20,712 | **−1.72 MiB (−7.8%)** |
| `epoll` idle 16k conns | 5/5 | — | — | — | 20,296 / 18,000 | **−2.24 MiB (−11.3%)** |
| `io_uring` async 8k `/delay/10` | 5/5 | 500,088 | 499,832 | 0.999 (1.002) | 25,816 / 17,744 | **−7.88 MiB (−31.3%)** |
| `epoll` async 8k `/delay/10` | 5/5 | 538,681 | 543,149 | 1.008 (1.007) | 17,700 / 15,908 | **−1.75 MiB (−10.1%)** |
| `io_uring` baseline `/plaintext` | 5/5 | 1,144,548 | 1,145,541 | 1.001 (1.001) | 10,400 / 4,252 | **−6.00 MiB (−59.1%)** |
| `epoll` baseline `/plaintext` | 5/5 | 1,072,035 | 1,076,879 | 1.005 (1.005) | 1,524 / 1,492 | −0.03 MiB |
| `io_uring` pipelined ×16 `/plaintext` | 5/4 | 9,836,712 | 10,057,166 | **1.022 (1.021)** | 10,820 / 4,664 | **−6.01 MiB (−56.9%)** |
| `epoll` pipelined ×16 `/plaintext` | 4/5 | 9,187,418 | 9,371,086 | **1.020 (1.022)** | 1,564 / 1,528 | −0.04 MiB |
| `io_uring` params `/users/:uid/posts/:pid` | 5/5 | 1,147,168 | 1,145,481 | 0.999 (1.001) | 10,396 / 4,236 | **−6.02 MiB (−59.3%)** |
| `epoll` params `/users/:uid/posts/:pid` | 5/5 | 1,060,946 | 1,062,486 | 1.001 (1.001) | 1,532 / 1,492 | −0.04 MiB |
| `io_uring` bulk 64 KiB `POST /echo` | 5/5 | 384,097 | 385,175 | 1.003 (0.995) | 18,088 / 18,908 | +0.80 MiB |
| `epoll` bulk 64 KiB `POST /echo` | 5/5 | 420,459 | 426,366 | **1.014 (1.015)** | 2,540 / 2,612 | +0.07 MiB |

Adopted; zero regressions across all 10 active scenarios, with `+2.0–2.2%` pipelined throughput
gains on both backends and `-6.0` to `-7.9 MiB` `RssAnon` reductions on `io_uring` (`-1.75` to
`-2.24 MiB` on high-connection `epoll`). Public `Request` shrinkage stays deferred to a
breaking-change release. Report: [report.md](../bench/results/event-loop-memory-2026-12-17/report.md).

## LZ4 and Snappy codecs (Kafka, Pulsar) (M15-T48, 2026-12-17)

Measured on the quiet host (`gpu51`, Ryzen 7 7800X3D, Linux 7.0.0-44-generic, `rustc 1.100.0`)
in one `quiet.sh` window (`2026-12-18 00:25:15-00:40:05 +08:00` / `2026-12-17 16:23:53-16:40:21 UTC`
including build/clean): **base** = `c2e27e561` (unmodified `akio-lz4` and `akio-snappy`, ADR-204 /
akit A330 baseline on `main`), **akio** (`cur`) = `b55f1e509` (safe-Rust `#![forbid(unsafe_code)]`,
zero-dependency optimizations in `crates/akio-lz4` and `crates/akio-snappy` from `84a102099`,
`2c38994a0`, and `91b92e16b`), compared in `tools/codec-bench` against C `liblz4` 1.10.0
(`lz4-sys 1.11`), pure-safe `lz4_flex 0.11.7` (`safe-encode` + `safe-decode` + `frame`), and
`snap 1.1.2`. Corpora: `kafka-16k.json` (`16,384` B), `kafka-64k.json` (`65,536` B),
`kafka-1m.json` (`1,048,576` B), and `silesia.tar` (`211,957,760` B); pinned to CPUs 2-9, 7
rotating rounds, short single-row processes (`BENCH_WARMUP_MS=40`, `BENCH_MS=350` Kafka; 1 warm-up
call, `BENCH_MS=400` Silesia), decimal MB/s (`10^6` B/s), CPU `us/MB` from
`/proc/self/task/*/schedstat`, and cross-decode checks before timing.

| Codec | Corpus | size (ratio) akio / ref / flex | enc base MB/s | enc akio MB/s | enc ref MB/s | enc flex MB/s | dec base MB/s | dec akio (ref) MB/s | dec ref MB/s | dec flex MB/s | CPU us/MB enc akio / ref ; dec akio / ref |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| lz4-frame | Kafka 16 KiB | 6,936 (0.423) / 6,944 (0.424) / 6,574 (0.401) | 1,553.9 | 1,733.1 | 1,975.7 | 1,022.3 | 2,872.0 | 4,165.4 | 7,586.7 | 1,224.7 | 576.9 / 506.1 ; 240.1 / 131.8 |
| lz4-frame | Kafka 64 KiB | 26,317 (0.402) / 25,818 (0.394) / 25,321 (0.386) | 1,551.7 | 1,714.7 | 1,920.1 | 972.0 | 2,798.1 | 4,206.3 | 8,320.3 | 1,748.9 | 582.7 / 520.6 ; 237.7 / 120.2 |
| lz4-frame | Kafka 1 MiB | 419,440 (0.400) / 412,010 (0.393) / 405,516 (0.387) | 953.3 | 1,023.7 | 1,168.8 | 838.3 | 1,802.4 | 2,784.0 | 5,652.2 | 3,642.4 | 976.0 / 854.4 ; 359.6 / 176.9 |
| lz4-frame | Silesia (212 MB) | 104,366,213 (0.492) / 102,463,068 (0.483) / 104,087,103 (0.491) | 643.0 | 678.3 | 762.7 | 634.0 | 923.3 | 1,468.2 | 1,896.2 | 1,560.4 | 1474.3 / 1311.5 ; 680.9 / 527.2 |
| lz4-block | Kafka 16 KiB | 6,921 (0.422) / 6,929 (0.423) / 6,920 (0.422) | 1,551.2 | 1,730.1 | 2,023.4 | 1,850.9 | 3,016.3 | 4,431.3 | 8,952.5 | 6,931.2 | 577.7 / 494.0 ; 225.7 / 111.7 |
| lz4-block | Kafka 64 KiB | 26,302 (0.401) / 25,803 (0.394) / 25,306 (0.386) | 1,549.9 | 1,714.8 | 1,954.1 | 1,736.8 | 2,838.8 | 4,314.2 | 8,385.9 | 6,543.3 | 582.7 / 511.7 ; 231.8 / 119.2 |
| lz4-block | Kafka 1 MiB | 411,291 (0.392) / 401,204 (0.383) / 401,170 (0.383) | 851.6 | 879.2 | 1,176.8 | 909.9 | 2,477.4 | 3,466.5 | 10,454.1 | 5,023.2 | 1138.5 / 849.3 ; 288.2 / 95.8 |
| lz4-block | Silesia (212 MB) | 101,630,779 (0.479) / 100,881,385 (0.476) / 101,066,760 (0.477) | 618.0 | 635.7 | 803.5 | 721.5 | 1,070.9 | 1,585.5 | 2,045.0 | 1,796.5 | 1572.9 / 1245.5 ; 630.3 / 488.9 |
| snappy-raw | Kafka 16 KiB | 6,616 (0.404) / 6,616 (0.404) / - | 1,043.6 | 1,325.6 | 1,831.8 | - | 2,413.9 | 3,946.5 | 4,873.2 | - | 754.3 / 545.4 ; 253.5 / 205.2 |
| snappy-raw | Kafka 64 KiB | 24,825 (0.379) / 24,825 (0.379) / - | 1,114.3 | 1,344.7 | 1,755.7 | - | 2,016.3 | 3,747.6 | 4,640.0 | - | 743.5 / 569.1 ; 266.8 / 215.5 |
| snappy-raw | Kafka 1 MiB | 398,975 (0.380) / 398,975 (0.380) / - | 754.3 | 888.8 | 1,066.9 | - | 1,605.0 | 2,701.1 | 3,229.3 | - | 1123.8 / 937.2 ; 369.8 / 309.6 |
| snappy-raw | Silesia (212 MB) | 102,126,770 (0.482) / 102,126,770 (0.482) / - | 548.8 | 640.2 | 728.4 | - | 782.6 | 1,158.6 | 1,363.9 | - | 1563.5 / 1371.4 ; 863.3 / 732.8 |
| snappy-xerial | Kafka 16 KiB | 6,636 (0.405) / 6,636 (0.405) / - | 1,047.7 | 1,331.7 | 1,838.2 | - | 2,369.2 | 3,933.4 | 4,885.8 | - | 750.9 / 544.0 ; 254.1 / 204.7 |
| snappy-xerial | Kafka 64 KiB | 25,582 (0.390) / 25,582 (0.390) / - | 1,099.6 | 1,356.5 | 1,825.7 | - | 2,071.4 | 3,797.0 | 4,808.2 | - | 736.7 / 547.7 ; 263.3 / 208.0 |
| snappy-xerial | Kafka 1 MiB | 409,497 (0.391) / 409,497 (0.391) / - | 772.7 | 924.5 | 1,128.1 | - | 1,663.8 | 2,880.5 | 3,397.7 | - | 1080.2 / 885.3 ; 347.2 / 294.6 |
| snappy-xerial | Silesia (212 MB) | 105,573,884 (0.498) / 105,573,884 (0.498) / - | 541.2 | 640.8 | 735.3 | - | 743.0 | 1,144.0 | 1,309.5 | - | 1559.2 / 1361.0 ; 874.3 / 762.7 |

(`ref` is `liblz4` for LZ4 and `snap` for Snappy; `flex` is `lz4_flex`; `dec akio (own)` and per-cell ranges appear in [report.md](../bench/results/lz4-snappy-2026-12-17/report.md).)

Safe-Rust optimizations (`Out` `WILD=32` pre-zeroed frontier, local slice/cursor fast 16/18 B copies clamped to `buf.len().min(limit)`, `<=64 KiB` stack `[u16; 4096]` + `LZ4_SCRATCH`, `>64 KiB` `LZ4_U32_TABLE` + `8 KiB` stack flush with bounded `write_short_seq` in `akio-lz4`; bounded geometric `Out` growth eliminating `O(N^2)` xerial `reserve_exact`, `COPY_TABLE`, 16 B fast copies, adaptive `table_log_for` 8..=14, and `SNAPPY_SCRATCH` in `akio-snappy`) keep `#![forbid(unsafe_code)]`, zero dependencies, public API, and compressed byte counts identical to `base`. Gains vs `base`: `+2.9-11.5%` encode / `+39.9-59.0%` decode on LZ4, and `+16.7-27.1%` encode / `+48.0-85.9%` decode on Snappy. `akio-snappy` produces bit-identical byte counts to `snap` (`0.724-0.879×` encode, `0.790-0.874×` decode). `akio-lz4` compresses within `-0.12%` to `+2.51%` of `liblz4` size, outpaces `lz4_flex::frame` by `1.070-1.764×` encode and `2.405-3.401×` decode on 16/64 KiB Kafka frames, and trails C `liblz4` (`0.747-0.893×` enc, `0.332-0.775×` dec) and raw `lz4_flex::block` decode (`0.639-0.883×`) due to safe-Rust slice bounds checks and the compact 4096-entry LZ4 hash. Checked; no further cheap safe-Rust pass.

Hygiene: 896/896 rows, 0 failed/zero-rate rows, 0 retries, 0 errors; 57 CONTENDED rows excluded
(`other_ms_s` 15.6-833.3), 0 CONTENDED_lost, 839 clean rows, clean n 5-7/cell across all 128 cells;
quiet.state present and fit-llm inactive on 896/896, qwen4 active on 896/896, clean other
0.0-50.0 ms/s, clean non-neg strata 0.0-4.6 ms/s (6 clean rows recorded negative strata deltas
-152,142.9 to -21,184.4 ms/s from a strata process exit, other 0.0-10.7 ms/s). Services
restored, `/root/t48` cleaned, df 48G after clean.
Report: [report.md](../bench/results/lz4-snappy-2026-12-17/report.md).

## HTTP/1 responses encoded straight into the send queue (M15-T54, 2026-12-17)

ADR-223 (`HttpConfig::encode_into_send_queue`) measured on `gpu51` (`AMD Ryzen 7 7800X3D 8-Core
Processor`, Linux `7.0.0-44-generic`, `h2load nghttp2/1.59.0`) in one `quiet.sh` window
(`2026-12-17 18:54:09–19:04:29` local / `10:54:09–11:04:29` UTC), server CPUs `0-3` (4 threads),
load `4-11` (`h2load --h1 -c 256`, `-m 16` for pipelined, 2 s timed after 1 s warm-up), and
in-process CPUs `2-9` (`800,000` × depth 16 after 80k warm-up). 7 rounds × 7 workloads × 2 modes
(`off`/`on`, flipped on even rounds) × 2 trees (`base` `c2e27e561` vs candidate Prototype 2A
`cur` `0ec9d7d50`, alternating order) = `196/196` rows (`0` failed, `2` retries (`AddrInUse`, both
succeeded on attempt 2), `0` errors; `5` `CONTENDED` excluded, `191` clean rows, `n = 6–7` per
cell, `0` `CONTENDED_lost`, clean `other` `0.0–39.4 ms/s`, clean `strata` `0.0–4.9 ms/s`):

| Workload (`main` `c2e27e561` clean rows) | n (off/on) | off req/s | on req/s | on/off (paired) | off → on ns/req | CPU µs/req off → on |
|---|---:|---:|---:|---:|---:|---|
| In-proc 16-req pipeline (`encode_plain`) | 7/7 | 5,312,137 | 5,755,901 | 1.084 (1.081) | 188.2 → 173.7 | 0.188 → 0.174 |
| In-proc 16-req pipeline (`Response::encode` + header) | 7/7 | 3,668,536 | 3,661,543 | 0.998 (1.051) | 272.6 → 273.1 | 0.273 → 0.273 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) | 6/7 | 501,807 | 502,276 | 1.001 (1.009) | 1,992.8 → 1,990.9 | 7.438 → 7.436 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) | 6/7 | 4,975,556 | 5,042,784 | 1.014 (1.018) | 200.9 → 198.3 | 0.788 → 0.775 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) | 6/7 | 4,980,984 | 5,071,456 | 1.018 (1.024) | 200.8 → 197.2 | 0.786 → 0.765 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) | 7/7 | 5,942,290 | 6,101,327 | 1.027 (1.027) | 168.3 → 163.9 | 0.673 → 0.656 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) | 7/6 | 4,417,224 | 4,484,216 | 1.015 (1.028) | 226.4 → 223.0 | 0.893 → 0.873 |

| Candidate Prototype 2A (`cur` `0ec9d7d50` vs `base` `c2e27e561`) | n (base/cur) | base req/s | cur req/s | cur/base (paired) | CPU µs/req (b / c) |
|---|---:|---:|---:|---:|---|
| In-proc 16-req pipeline (`encode_plain`) (off / on) | 7/7 · 7/7 | 5,312,137 / 5,755,901 | 5,473,319 / 5,829,707 | 1.030 (1.029) / 1.013 (1.013) | 0.188/0.183 · 0.174/0.172 |
| In-proc 16-req pipeline (`Response::encode` + hdr) (off / on) | 7/7 · 7/7 | 3,668,536 / 3,661,543 | 3,532,371 / 3,751,168 | 0.963 (0.971) / 1.024 (1.025) | 0.273/0.283 · 0.273/0.267 |
| Loopback epoll keep-alive (`-c 256`) (off / on) | 6/7 · 7/7 | 501,807 / 502,276 | 501,694 / 503,922 | 1.000 (1.006) / 1.003 (1.008) | 7.438/7.405 · 7.436/7.425 |
| Loopback epoll pipelined (`-c 256 -m 16`) (off / on) | 6/6 · 7/7 | 4,975,556 / 5,042,784 | 5,016,084 / 5,125,112 | 1.008 (1.001) / 1.016 (1.014) | 0.788/0.780 · 0.775/0.758 |
| Loopback work-stealing pipelined (`-c 256 -m 16`) (off / on) | 6/7 · 7/7 | 4,980,984 / 5,071,456 | 4,962,272 / 5,133,080 | 0.996 (1.007) / 1.012 (1.006) | 0.786/0.778 · 0.765/0.758 |
| Loopback io_uring pipelined (`-c 256 -m 16`) (off / on) | 7/7 · 7/7 | 5,942,290 / 6,101,327 | 5,982,288 / 6,131,206 | 1.007 (1.008) / 1.005 (1.005) | 0.673/0.668 · 0.656/0.654 |
| Loopback epoll pipelined (`/hdr`) (off / on) | 7/7 · 6/7 | 4,417,224 / 4,484,216 | 4,394,512 / 4,513,080 | 0.995 (0.992) / 1.006 (1.001) | 0.893/0.891 · 0.873/0.874 |

`main` (`c2e27e561`) already captures the available pipelined saving (~`14.5 ns/req` in-process,
`1.084×` / `-7.8%` CPU; `1.014–1.027×` / `-1.6%` to `-2.7%` CPU on loopback `h2load --h1`), with
`epoll` keep-alive unchanged (`1.001×`). Candidate Prototype 2A (`0ec9d7d50`) moved live socket
`h2load` by only `0.995–1.016×` while regressing `inproc-hdr-off` `0.963×` (`paired 0.971×`,
`272.6 → 283.1 ns/req`), so it was **not landed** and all three production files stay on
`c2e27e561`. Not measured: TLS/kTLS fallback paths, deferred `ResponseSlot` fills, bodies over
`RING_TAIL` (4 KiB), HTTP/2/3, non-loopback networks, PGO/LTO. Report:
[report.md](../bench/results/h1-encode-sendq-2026-12-17/report.md).
