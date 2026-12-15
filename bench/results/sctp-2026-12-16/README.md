# M15-T23: SCTP data channels against usrsctp

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row said there was no comparison against usrsctp; this
directory holds the two in-memory tools, the raw rows and the report.

## What was compared

- `akio`: `crates/akio-sctp/examples/sctp_bench.rs`, unchanged, `sctp_bench 200 data` — two
  associations wired back to back, DATA chunks (akio's `data` mode), default configuration
  otherwise (zero checksum, RFC 9653, negotiated between the two associations).
- `usrsctp` at commit `c8aebc9` (master, 2026-12-16), CMake Release with
  `-Dsctp_build_programs=ON`: [tools/usrsctp-bench.c](tools/usrsctp-bench.c), two associations on
  `AF_CONN` addresses (`conn_output` queues each packet, the loop delivers it with
  `usrsctp_conninput`), `usrsctp_init_nothreads`, `usrsctp_handle_timers`, non-blocking
  `usrsctp_sendv` / `usrsctp_recvv`, DATA chunks (no I-DATA), CRC-32c per packet. The same four
  scenarios and payload totals as akio's example.

Both in one process, one OS thread, no sockets; 200 MB per scenario (the 1 KiB one 50 MB); 7
rounds, the tools alternating order every round; medians with min–max, and `akio/usrsctp` as the
median of the per-round ratios. The load average recorded with every row was 0.08–0.22 (idle
host; `fit-llm` stopped and restored by `quiet.sh`). One earlier run is under
[raw/superseded](raw/superseded) (a receive-loop bug counted a few messages past the target),
not averaged with the published one.

## Files

- `tools/`: `build.sh` (akio's example and `usrsctp-bench.c` against `$W/usrsctp`), `run.sh` (the
  7 rounds, alternation, normalised rows), `usrsctp-bench.c`.
- `raw/rows.tsv`: round, load average, tool, scenario, MB/s, packets, seconds (`packets` is each
  tool's own count: akio's packets transmitted, usrsctp's messages received).
- `raw/env.txt`: host, kernel, CPUs, load average, free space, usrsctp commit, akio commit, gcc;
  `raw/run.log`: the window's `quiet.sh` log and the driver's output.

## Reproducing

```sh
# on the host, usrsctp built at $W/usrsctp (cmake Release, -Dsctp_build_programs=ON), tree at $W/src:
W=/root/m15t23 bench/results/sctp-2026-12-16/tools/build.sh
W=/root/m15t23 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t23 && ROUNDS=7 MB=200 bash tools/run.sh'
```

## Host housekeeping

The host had no cmake: `cmake`, `cmake-data`, `libjsoncpp25` and `librhash0` were installed with
apt for the usrsctp build and purged afterwards (`which cmake` empty, not in `dpkg`). usrsctp, its
build, the Rust target and the run directories lived in `/root/m15t23` and were removed at close;
`df` was 50G free at open and 50G at close.

## Not measured

The transport path (loopback UDP / DTLS; both are in-memory sans-io); usrsctp with I-DATA
(`SCTP_INTERLEAVING_SUPPORTED`), zero checksum, loss, reordering or partial reliability; other
message sizes and channel counts; CPU time per byte separately from wall time.
