# M15-T56: KCP bulk with FEC — stop the drops and close the kcp-go gap

**Status: measured and adopted (2026-12-19).** Same-run on `gpu51` under `quiet.sh`, 3 rotating
rounds: **base** `main` `dd1bf4fcfc` vs **candidate** `394378cfd` (this report follows the
measured code commit) vs **kcp-go v5** (`github.com/xtaci/kcp-go/v5` v5.7.4). Every bulk and echo
cell uses the same two `kcp-bench` builds for base and candidate and the repository's Go
benchmark for kcp-go. See [raw/summary.md](raw/summary.md) for the complete medians and
[raw/meta.tsv](raw/meta.tsv) with an `RcvbufErrors` delta for every run.

Window: `2026-12-19T04:49:46Z–04:54:38Z` (12:49:46–12:54:38 +08:00), 16-CPU Ryzen 7 7800X3D,
Linux 7.0.0-44-generic. Bulk is 512 MB in 16 KiB messages; echo is 64 B with 64 in flight for
5 s. One `/root/akio-bench/quiet.sh run` window; each round rotates `main → opt → go`,
`opt → go → main`, `go → main → opt`. No run failed.

## Result

**The aes+FEC 10/3 gap is closed: 1164 → 2372 Mbit/s (2.038× main, 1.455× kcp-go).** None+FEC
10/3 is **2137 → 4119 Mbit/s (1.927× main, 1.852× kcp-go)**. Both FEC bulk cells go from a median
of 16,008 and 11,212 host `RcvbufErrors` to **0**, and from 212,130 and 152,485 retransmissions
to **0**. `RcvbufErrors` is the host's `/proc/net/snmp` `Udp.RcvbufErrors` delta around each
benchmark process; `retrans` is timeout + fast retransmissions for akio and kcp-go's reported
`RetransSegs` for the Go side.

### Bulk — medians of 3

| Crypt, FEC | main Mbit/s | M15-T56 Mbit/s | kcp-go Mbit/s | opt/main | opt/kcp-go | CPU ms/MB main → opt | RcvbufErrors main → opt | retrans main → opt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| plain, 0/0 | 19,547 | 19,486 | 3,298 | 0.997 | 5.908 | 0.96 → 0.96 | 107 → 78 | 1,468 → 1,036 |
| `none`, 0/0 | 8,497 | 10,910 | 3,000 | 1.284 | 3.637 | 1.62 → 1.33 | 1,348 → 184 | 21,455 → 3,193 |
| `aes`, 0/0 | 3,043 | 3,171 | 2,158 | 1.042 | 1.469 | 4.06 → 3.83 | 10,351 → 9,728 | 150,866 → 143,341 |
| `none`, FEC 10/3 | 2,137 | **4,119** | 2,224 | **1.927** | **1.852** | 5.04 → **3.63** | 11,212 → **0** | 152,485 → **0** |
| `aes`, FEC 10/3 | 1,164 | **2,372** | 1,630 | **2.038** | **1.455** | 9.06 → **5.86** | 16,008 → **0** | 212,130 → **0** |

### Echo — medians of 3 (64 B × 64 in flight)

| Crypt, FEC | main msg/s | M15-T56 msg/s | kcp-go msg/s | opt/main | CPU µs/msg main → opt | RcvbufErrors |
|---|---:|---:|---:|---:|---:|---:|
| plain, 0/0 | 423,831 | 419,032 | 208,393 | 0.989 | 4.78 → 4.85 | 0 → 0 |
| `none`, 0/0 | 331,567 | 350,078 | 208,055 | 1.056 | 6.48 → 6.06 | 0 → 0 |
| `aes`, 0/0 | 306,434 | 322,680 | 206,632 | 1.053 | 7.11 → 6.61 | 0 → 0 |
| `none`, FEC 10/3 | 245,855 | 277,281 | 159,231 | 1.128 | 8.25 → 7.34 | 0 → 0 |
| `aes`, FEC 10/3 | 226,414 | 245,380 | 155,261 | 1.084 | 9.01 → 8.22 | 0 → 0 |

Plain bulk is level (0.997×, 0.3% within this benchmark's known run-to-run variance, same CPU)
and plain echo is level (0.989×, CPU 4.78→4.85). Every other cell improves. Candidate beats
kcp-go v5 in every bulk and echo cell (ratios 1.455–5.908×).

## Diagnosis and what changed

The old gap was not fixed by changing kernel socket buffer sizes, and this task adds no socket
buffer API. The receive-buffer overflow was downstream of a CPU-bound per-datagram path: in
the FEC cells the receiver kept falling behind, the host counted 11–16 thousand
`RcvbufErrors`, and each drop caused a retransmission storm (more than 200,000 retransmits in
aes+FEC). Five code changes remove that work without touching the public API or wire format:

1. **FEC RS multiply table (`rs.rs`)** — a 64 KiB GF(2^8) product table indexed by coefficient
   replaces the log/exp lookup for every byte of every data shard in encode and reconstruct.
2. **Reusable FEC decoder (`fec.rs`)** — four `MAX_SETS + 1` slot-owned sets retain their shard
   `Vec`s across groups; a 256-bit present mask replaces `Option<Vec<u8>>` and per-group
   allocations; recovered packets pass through the input callback instead of allocating
   `Vec<Vec<u8>>`.
3. **Owned-buffer trim (`crypt.rs`, `frame.rs`)** — `Crypt::open` removes its header with
   `copy_within` + `truncate` instead of `split_off`; clear `none` datagrams fail or pass the
   CRC check in place and are borrowed through `Cow` rather than copied twice.
4. **Batched OS nonces (`crypt.rs`)** — each thread refills a 1 KiB nonce batch from the OS
   (one syscall per ~64 datagrams); the process id is checked so a forked child discards the
   parent's buffer. The existing counter fallback is kept.
5. **FEC-scoped send batches (`lib.rs`, `frame.rs`)** — outside a handler callback, a flush
   with FEC on and at least 8 datagrams is corked so akio-core's UDP path emits it as one
   `sendmmsg`/GSO batch instead of one syscall per datagram. Plain sessions keep the direct
   path. A handler's reply never clears the I/O loop's receive-batch cork (`in_handler`):
   the loop still flushes the whole batch itself, which is what keeps echo level or better than
   main.

The `raw-no-batch` directory preserves the intermediate candidate (`793a8378e`) with all
changes except item 5. It was a 5-round same-run A/B on the same host and shows why item 5
is needed: without it aes+FEC 10/3 was 1,477 vs 1,138 Mbit/s (1.298×), still 15,937
`RcvbufErrors` and 217,681 retransmits; none+FEC 10/3 was 2,830 vs 2,015 (1.404×) with 7,201
drops. With the scoped batch on, both cells reach zero drops/retransmits and 2.0× main. Its
plain bulk was 19,148 vs 18,850 (1.016×) and its echo cells were 1.01–1.13×, so the opt-in
scope for FEC-only large flushes matches the diagnosis rather than hiding a regression.

## Verification

- `cargo test -p akio-kcp` — all unit (12), integration (9) and doc tests pass; the new tests
  cover decoder set reuse/eviction and nonce freshness across buffer refills.
- `cargo clippy -p akio-kcp --all-targets -- -D warnings` — clean.
- `tools/interop/kcp/run.sh` — all six kcp-go v5 crypt/FEC combinations in both directions,
  plus drop-every-7th relay for aes 10/3 (recovered 310, fast retransmits 43) and
  aes-128-gcm 4/2 (recovered 360, fast retransmits 2): all passed (log:
  [raw/interop-local.txt](raw/interop-local.txt)).
- No public API changes; no dependency changes; no wire-format changes.
- Host cleanup: `/root/m15-t56` removed, `quiet.state` absent, model services active
  ([raw/host-after-clean.txt](raw/host-after-clean.txt)).

## Reproduce

```sh
bench/results/kcp-fec-2026-12-19/tools/run.sh 3    # one quiet.sh window, ~5 minutes on gpu51
bench/results/kcp-fec-2026-12-19/tools/run.sh clean
```

`main` is the default base ref (`BASE=main`), and the harness archives it into a clean source tree
before copying the candidate's `kcp-bench.rs` example into both trees. Base and candidate are
built in separate target directories and their hashes are in [raw/build.log](raw/build.log)
(they must differ). `tools/run.sh` cleans `/root/m15-t56` separately so the evidence is kept
locally.
