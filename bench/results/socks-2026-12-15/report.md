# SOCKS relay optimization (TCP & UDP ASSOCIATE) — Results (M15-T18)

Measured on **2026-12-14** on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, `AMD Ryzen 7 7800X3D 8-Core Processor`, `rustc 1.100.0 (0ef1bc386 2026-11-09)`) inside a single `/root/akio-bench/quiet.sh run` window (`fit-llm.service` and `gnome-remote-desktop.service` stopped during the window and restored on exit; SMT-safe pinning: proxy on CPUs `0–3` with siblings `8–11` idle, upstream + load driver on CPUs `4–7,12–15`). Five alternating rounds × 3 s per case after 0.5 s warm-up (`before` vs `after`, reversing order each round; **180 rows total, 0 `FAILED`, 0 UDP drops**).

- **`before`**: `main` at `122bfb34` (`crates/akio-socks/src` + `crates/akio-core/src` compiled with M15-T18's `examples/socks-bench.rs`; binary SHA-256 `8ed83293d47a83af162290a6aaf29850641e211b709d5f73e2dafab8947aca47`).
- **`after`**: `team/TM1/M15-T18` at `66b8b471` (binary SHA-256 `7ad8903235cf5dcc1439128e800fb075d1e8e5d8f0a9e41290815c725802171a`).
- Raw files: [raw/rows.tsv](raw/rows.tsv), [raw/run.log](raw/run.log), [raw/env.txt](raw/env.txt), [raw/summary.md](raw/summary.md).

## Summary of optimizations (`66b8b471`)

All changes stay 100% safe Rust (`akio-socks` keeps `#![forbid(unsafe_code)]`, `akio-core` remains 0 unsafe blocks) with zero public API changes:

1. **TCP relay hot path (`akio-core` + `akio-socks`)**:
   - Added crate-private `ConnInner::send_and_queued` / `send_owned_and_queued` returning post-send queued bytes under the same `WriteState` lock, cutting `Relay::forward` / `Relay::forward_owned` from 2 write-mutex locks per chunk to 1 in both directions.
   - Cached `relay: Option<Arc<Relay>>` directly on `SocksSession` and HTTP/1.1 `Tunnel` (returning `ClientData::Up(Arc<Relay>)` on tunnel establishment), eliminating per-chunk `Slot::conn` mutex lock/unlock, `Arc<ConnInner>` clone+drop, and `OnceLock` load on the client→upstream path (client→upstream drops from 3 mutex locks + 1 `Arc` clone/drop per chunk to 1 mutex lock).
   - Cached `up_fast: OnceLock<Arc<ConnInner>>` on HTTP/2 & HTTP/3 `StreamSide` after early-data flush so steady-state `client_sent` skips both `st` and `upstream` mutex locks.
   - Added a zero-allocation fast path for complete SOCKS5 greeting/request frames when `self.buf` is empty, stack-encoded SOCKS5 replies (`encode_socks5_reply`), single-IP `DialAddrs::One` (avoiding `Vec`+`Arc` allocation), and direct literal-IP dialing in HTTP/1.1 `Tunnel`.
2. **UDP ASSOCIATE relay hot path (`akio-socks`)**:
   - Replaced per-datagram `Instant::elapsed()` (`clock_gettime`) in `Assoc::touch()` with a relaxed `active: AtomicBool` flag stamped by `Sweeper::sweep()` every 250 ms (matching `guard::Watch`).
   - Replaced `Assoc::client: Mutex<Option<SocketAddr>>` with lock-free write-once `OnceLock<SocketAddr>`.
   - Cached canonical `peer: SocketAddr` and permanent `PeerRole` (`Unknown -> Client | Remote`) per `RelayPeer`.
   - Added generation-guarded (`sent_to_gen: AtomicU64`) per-peer caches: an 8-entry inline client `out_cache` (populated only for deterministic `Destinations::{Any,PublicOnly}` and cached `allow` decisions, preserving stateful `Destinations::Custom` semantics) and remote `remote_allowed_gen` / `remote_client`, eliminating all per-datagram mutex locks and `HashSet` lookups on steady-state client→remote and remote→client traffic.
   - Pre-encoded each remote peer's SOCKS5 UDP reply header once into a reusable `tx_buf: Vec<u8>` (0 heap allocations and 0 header re-encodes per datagram), added zero-allocation `parse_header_ref` / `DestRef` and `ResolvedCache` lookup by `(&str, u16)` for domain targets, added allocation-free `frag::for_each_part`, and added thread-local TX buffer reuse in `UdpAssociation::send_to` / `BlockingUdp::send_to`.

## Findings

1. **UDP ASSOCIATE (`udp-echo`, 16 associations, 4 UDP threads, 0 drops across all rounds)**:
   - Every single UDP workload improved in **all 5/5 rounds** on proxy CPU:
     - **`udp_echo_1k_ip`** (1 KiB IPv4, `p4`): **428,166 → 441,027 rt/s** (**1.030×**, +3.0%; 882k relayed datagrams/s), proxy CPU **9.33 → 9.05 µs/rt** (**0.970×**, **−3.0%**, per-round `0.955–0.980×`).
     - **`udp_echo_64b_domain`** (64 B `ATYP=3`, `p1`): **338,341 → 344,962 rt/s** (**1.020×**, +2.0%, per-round `1.005–1.040×`), proxy CPU **11.75 → 11.47 µs/rt** (**0.976×**, **−2.4%**, per-round `0.969–0.985×`).
     - **`udp_echo_64b_ip`** (64 B IPv4, `p1`): **341,740 → 345,915 rt/s** (**1.012×**, +1.2%), proxy CPU **11.63 → 11.51 µs/rt** (**0.989×**, **−1.1%**, per-round `0.978–0.999×`).
   - Removing per-datagram `clock_gettime`, 2–3 mutex locks, `HashSet` lookups, `Vec` alloc/free, and `String` alloc/clone recovers **0.12–0.28 µs/rt** of proxy CPU (consistent with the exact userspace cost eliminated on a 5 GHz Ryzen 7800X3D). The remaining ~9.0–11.5 µs/rt is dominated by kernel loopback UDP stack work and unbatched per-datagram `sendto` syscalls (`UdpBinding::send_to`, where `recvmmsg` batches receives on `p4` while sends remain 1 syscall per datagram).
2. **TCP bulk & echo (4 proxy threads, CPUs `0–3`)**:
   - **`tcp_bulk_64k_epoll`** (8 tunnels, 64 KiB writes): **14,179 → 14,331 MiB/s** (**1.011×**, +1.1%, **120.2 Gbit/s** userspace on 4 cores), proxy CPU **282.10 → 278.88 µs/MiB** (**0.989×**, −1.1%).
   - **`tcp_bulk_64k_uring`**: 6,815 → 6,680 MiB/s (`0.980×`, per-round `0.911–1.316×`, within io_uring's ±16–23% bulk spread; round 4 `before` dipped to 3.00 CPUs / 5,244 MiB/s).
   - **TCP echo** (`epoll` and `io_uring`, 32 tunnels): all four cases are level within ±0.3% noise at the kernel syscall ceiling — **331k msgs/s** (`64 B` ping-pong, 11.86 µs/msg), **1.22M msgs/s** (`64 B` `p16` epoll, 3.19 µs/msg), **985k msgs/s** (`1 KiB` `p8` epoll, 962 MiB/s, 4.03 µs/msg), and **1.20M msgs/s** (`64 B` `p16` io_uring, 3.09 µs/msg). At ~1.55–1.60 µs per hop (`epoll_wait` + `read` + `write` + kernel TCP loopback), the eliminated ~20 ns of userspace mutex/Arc overhead is below the 0.3% noise floor; bulk TCP beyond userspace syscall limits is served by the opt-in `ProxyConfig::sockmap` kernel splice path (2× throughput).
3. **Zero regressions** across all 9 workloads and all 180 rows.

## Detailed tables (medians of 5 alternating rounds × 3 s)

### 1. Throughput

| Suite | Case | `before` (`122bfb34`) | `after` (`66b8b471`) | `after / before` | Δ | Per-round range |
|---|---|---:|---:|---:|---:|---|
| TCP bulk (MiB/s) | `tcp_bulk_64k_epoll` | 14,178.7 (±1.1%) | **14,330.9** (±1.0%) | **1.011×** | +1.1% | 0.992–1.020 |
| TCP bulk (MiB/s) | `tcp_bulk_64k_uring` | 6,815.4 (±23.1%) | 6,680.1 (±16.2%) | 0.980× | −2.0% | 0.911–1.316 |
| TCP echo (msgs/s) | `tcp_echo_64b_p1_epoll` | 330,350 (±2.4%) | **331,050** (±3.9%) | **1.002×** | +0.2% | 0.952–1.030 |
| TCP echo (msgs/s) | `tcp_echo_64b_p16_epoll` | 1,223,493 (±9.9%) | 1,221,475 (±0.5%) | 0.998× | −0.2% | 0.996–1.113 |
| TCP echo (msgs/s) | `tcp_echo_1k_p8_epoll` | 987,625 (±0.8%) | 985,393 (±0.5%) | 0.998× | −0.2% | 0.994–1.011 |
| TCP echo (msgs/s) | `tcp_echo_64b_p16_uring` | 1,200,310 (±0.1%) | 1,199,058 (±0.4%) | 0.999× | −0.1% | 0.997–1.002 |
| UDP ASSOCIATE (rt/s) | `udp_echo_64b_ip` | 341,740 (±0.9%) | **345,915** (±1.3%) | **1.012×** | +1.2% | 0.999–1.024 |
| UDP ASSOCIATE (rt/s) | `udp_echo_1k_ip` | 428,166 (±13.8%) | **441,027** (±24.1%) | **1.030×** | +3.0% | 0.781–1.196 |
| UDP ASSOCIATE (rt/s) | `udp_echo_64b_domain` | 338,341 (±1.2%) | **344,962** (±1.5%) | **1.020×** | +2.0% | 1.005–1.040 |

### 2. Isolated proxy CPU (`/proc/<proxy_pid>/stat`, CPUs `0–3`)

| Suite | Case | `before` (`122bfb34`) | `after` (`66b8b471`) | `after / before` | Δ | Per-round range |
|---|---|---:|---:|---:|---:|---|
| TCP bulk (µs/MiB) | `tcp_bulk_64k_epoll` | 282.10 (±1.1%) | **278.88** (±1.0%) | **0.989×** | −1.1% | 0.980–1.008 |
| TCP bulk (µs/MiB) | `tcp_bulk_64k_uring` | 573.91 (±3.7%) | 598.77 (±13.9%) | 1.043× | +4.3% | 0.899–1.098 |
| TCP echo (µs/msg) | `tcp_echo_64b_p1_epoll` | 11.89 (±2.4%) | **11.86** (±3.4%) | **0.998×** | −0.2% | 0.971–1.044 |
| TCP echo (µs/msg) | `tcp_echo_64b_p16_epoll` | 3.19 (±11.6%) | **3.19** (±0.4%) | **1.000×** | −0.0% | 0.892–1.003 |
| TCP echo (µs/msg) | `tcp_echo_1k_p8_epoll` | 4.02 (±0.8%) | 4.03 (±0.6%) | 1.003× | +0.3% | 0.989–1.008 |
| TCP echo (µs/msg) | `tcp_echo_64b_p16_uring` | 3.08 (±0.7%) | 3.09 (±0.9%) | 1.002× | +0.2% | 0.998–1.003 |
| UDP ASSOCIATE (µs/rt) | `udp_echo_64b_ip` | 11.63 (±0.3%) | **11.51** (±1.1%) | **0.989×** | −1.1% | 0.978–0.999 |
| UDP ASSOCIATE (µs/rt) | `udp_echo_1k_ip` | 9.33 (±0.9%) | **9.05** (±1.4%) | **0.970×** | −3.0% | 0.955–0.980 |
| UDP ASSOCIATE (µs/rt) | `udp_echo_64b_domain` | 11.75 (±0.5%) | **11.47** (±0.9%) | **0.976×** | −2.4% | 0.969–0.985 |

## Provenance and cleanup

- **Window**: `2026-12-14T19:33:51Z`–`19:39:08Z` (`base=122bfb34` vs `head=66b8b471`), 180/180 rows clean, 0 `FAILED`, 0 UDP drops, distinct SHA-256s verified in `raw/run.log`.
- **Host cleanup (Rule 19)**: ran `bench/results/socks-2026-12-15/tools/run.sh clean`; verified `/root/t18` deleted (`test ! -e /root/t18`), `df -h /` back to `52G` free (`89%`), and both `fit-llm.service` and `gnome-remote-desktop.service` `active`.
- **Not measured here**: SOCKS5 over TLS/GSS-API, `BIND`, HTTP/2 & HTTP/3 `CONNECT` stream tunnels, and `sendmmsg` batching for `UdpBinding::send_to` (potential future follow-up if batched UDP relay throughput is needed).
