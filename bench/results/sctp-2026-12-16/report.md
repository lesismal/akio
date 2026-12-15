# SCTP data channels against usrsctp (M15-T23)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `0454942a`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The question, from the DEV-PLAN row for SCTP data channels: there was no comparison against
**usrsctp**.

**Answer: akio-sctp delivers 3.9–7.1× usrsctp's payload rate in memory: 3,892 against 650 MB/s on
one channel of 64 KiB messages (5.98×), 3,649 against 516 MB/s on 1 KiB messages (7.07×), 3,885
against 620 MB/s on unordered 16 KiB messages (6.22×) and 2,519 against 648 MB/s on four channels
of 64 KiB messages (3.88×). Nothing in akio-sctp changed for this row.**

## What is compared

Both tools measure the same thing — MB/s of payload delivered on an established association, the
sender keeping its send queue full — in one process, one OS thread, with no sockets:

- **akio**: `crates/akio-sctp/examples/sctp_bench.rs`, unchanged, run as `sctp_bench 200 data`:
  two associations wired back to back (`poll_transmit` → `handle_packet`), DATA chunks (no
  I-DATA; that is akio's `data` mode) and the default configuration otherwise (zero checksum,
  RFC 9653, is negotiated between the two akio associations). 200 MB per scenario, the 1 KiB one
  50 MB (the example's own split).
- **usrsctp** at commit `c8aebc9` (master, 2026-12-16), built on the host with CMake Release and
  `-Dsctp_build_programs=ON`: [`tools/usrsctp-bench.c`](tools/usrsctp-bench.c). Two associations
  on `AF_CONN` addresses: `conn_output` copies each packet into a queue and the loop delivers it
  with `usrsctp_conninput` to the other end; `usrsctp_init_nothreads`, timers by
  `usrsctp_handle_timers`; non-blocking `usrsctp_sendv` until `EWOULDBLOCK`, `usrsctp_recvv`
  until `EWOULDBLOCK` (stopping at the target bytes); DATA chunks (usrsctp sends I-DATA only with
  `SCTP_INTERLEAVING_SUPPORTED` set, which this harness does not set); CRC-32c per packet.
  The same four scenarios and payload totals as akio's example.

The four scenarios of `sctp_bench`: one channel of 64 KiB messages (ordered), one channel of
1 KiB messages (ordered), one unordered channel of 16 KiB messages, four channels of 64 KiB
messages (ordered). 7 rounds, the two tools alternating order every round; medians with the
min–max over the rounds, and `akio/usrsctp` is the median of the per-round ratios with its range.

**Host.** The load average recorded with every row was 0.08–0.22: the host was otherwise idle
(`fit-llm` stopped by `quiet.sh` for the window and restarted afterwards; no container, no other
bench or build). One earlier run is kept under [raw/superseded](raw/superseded), not averaged: a
bug in the harness's receive loop let it count a few messages past the target; the harness now
stops at the target bytes.

## Results

| scenario | akio MB/s | usrsctp MB/s | akio / usrsctp |
|---|---:|---:|---:|
| 1 channel, 64 KiB ordered | 3,892 (3,769–3,943) | 649.7 (644.2–652.3) | **5.98** (5.79–6.07) |
| 1 channel, 1 KiB ordered | 3,649 (3,543–3,764) | 515.5 (507.8–516.3) | **7.07** (6.86–7.30) |
| 1 unordered, 16 KiB | 3,885 (3,650–3,924) | 620.0 (616.1–624.3) | **6.22** (5.89–6.34) |
| 4 channels, 64 KiB ordered | 2,519 (2,468–2,534) | 647.5 (641.4–651.8) | **3.88** (3.81–3.93) |

## Reading

- **akio is 3.9–7.1× faster than usrsctp in every scenario.** Both runs are in memory and
  single-threaded with no sockets in the measurement, so the difference is the stack: akio-sctp
  is sans-io (the sender's `poll_transmit` buffer is handed to the receiver's `handle_packet`
  as is, no mbuf pool, no socket layer, and the two akio associations negotiate zero checksum,
  RFC 9653, by default), where usrsctp allocates mbufs, copies through its socket buffers and
  computes CRC-32c per datagram.
- **usrsctp's own shape**: ~650 MB/s at 64 KiB and at four channels, 620 at unordered 16 KiB,
  516 at 1 KiB (per-message cost); the 1 KiB case is akio's widest ratio (7.07×).
- **akio's four-channel case is its slowest** (2,519 against 3,892 MB/s on one channel): the
  example's round robin over four channels, each with 1 MiB buffered, pays the per-channel
  scheduling; usrsctp's four-channel rate is its one-channel rate (648 against 650). The 4-channel
  ratio is therefore 3.88×, not ~6×.
- **akio's default for WebRTC data channels is I-DATA** (RFC 8260) when both sides offer it;
  ADR-037 measured that as 1.1–1.3× over the DATA mode measured here, so the default data-channel
  path is faster still than the DATA column above.

## Not measured

- **The transport path**: both are in-memory sans-io measurements; loopback UDP and DTLS
  (akio-webrtc's data channels) were measured only as ADR-037's loopback `Endpoint` A/B.
- **usrsctp's other configurations**: I-DATA (`SCTP_INTERLEAVING_SUPPORTED`), zero checksum,
  lossy / reordering / duplicating links, partial reliability (PR-SCTP), other message sizes and
  channel counts.
- **CPU time per byte** separately from wall time, and the split between the crypto (CRC), the
  record framing and the application loops.

## Reproducing

`bench/results/sctp-2026-12-16/tools/build.sh` builds akio's `sctp_bench` (`cargo build --release
-p akio-sctp --example sctp_bench`) and `usrsctp-bench.c` against the usrsctp build at
`$W/usrsctp`; `tools/run.sh` runs the 7 alternating rounds under `quiet.sh`. The raw rows
([raw/rows.tsv](raw/rows.tsv): round, load average, tool, scenario, MB/s, packets, seconds — the
packets column is each tool's own count: akio's packets transmitted, usrsctp's messages received),
the environment ([raw/env.txt](raw/env.txt)) and the window's `quiet.sh` log ([raw/run.log](raw/run.log))
are next to this file. usrsctp and its build, the Rust target and the run directories lived in
`/root/m15t23` and were removed at close. The host had no cmake: `cmake`, `cmake-data`,
`libjsoncpp25` and `librhash0` were installed for the build and purged afterwards (nothing left).
