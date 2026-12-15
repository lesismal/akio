# M15-T21: DTLS records and handshakes against OpenSSL and pion

**Run 2026-12-15 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row said the reference comparison was missing; this
directory holds the three in-memory tools, the raw rows and the report.

## What was compared

- `akio`: `crates/akio-dtls/examples/dtls-bench.rs` (DTLS 1.2 records) and `dtls-hs-bench.rs`
  (DTLS 1.2 / 1.3 full handshakes, DTLS 1.3 resumption, DTLS 1.3 records), unchanged, the same
  examples the row's earlier A/Bs used.
- `openssl`: [tools/openssl-bench.c](tools/openssl-bench.c) against **OpenSSL 4.1.0** (tag
  `openssl-4.1.0`, built from source on the host into `/root/m15t21/opt`; the host's OpenSSL
  3.0.13 has no `BIO_s_dgram_mem`, which the in-memory transport needs): two `SSL` objects on a
  pair of datagram memory BIOs, ECDSA P-256 self-signed, ECDHE, AES-128-GCM and
  ChaCha20-Poly1305, DTLS 1.2 and 1.3.
- `pion`: [tools/pion-bench](tools/pion-bench) against **pion/dtls v3.1.15**, Go 1.27.4: two pion
  `Conn`s on in-memory `net.PacketConn`s (datagrams through channels). **pion v3 is DTLS 1.2
  only**, so every DTLS 1.3 row is akio against OpenSSL.

One process, one thread, no sockets; 7 rounds, 200,000 records per record measurement, 300
handshakes per handshake measurement; the tools' jobs rotate every round, so the `akio`/reference
ratios are same-run. Medians with min-max over the rounds are in the report.

## Host state during the window

Under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, power profile `performance`, all restored on exit; `fit-llm` restarted itself
afterwards). The load average recorded with every row was **1.75-2.24**: a Docker container
`infallible_wiles` (cwd `/app`, running `go mod download`, about 1-8% of one CPU, not this run)
was on the host through the window. By `docs/rules.md` rule 17 the absolute rates are from a
mildly loaded host — **the same-run ratios are the comparison**, the absolute numbers carry that
caveat. A second 7-round run was taken when the container had left ([raw/contended](raw/contended)):
it was busier still — `fit-llm`'s inference process (`strata-vision`, 8 threads) came back during
it, the rows' load was 1.12-3.06 and one round of several measurements was pulled down — so the
first run is the one published and the second is kept, not averaged with it. The host's disk was
51G free before the window and 48G during it (the OpenSSL build and the Rust target);
`/root/m15t21` was removed at close.

## Files

- `tools/`: `build.sh` (akio examples, the OpenSSL harness against `$W/opt`, `pion-bench`, the
  P-256 certificate), `run.sh` (the 7 rounds, the rotation and the normalised rows),
  `openssl-bench.c`, `pion-bench/`.
- `raw/rows.tsv`: round, load average, tool, op (`records`, `handshakes`, `handshakes-resumed`),
  version, suite (one name across the tools: `AES-128-GCM`, `CHACHA20-POLY1305`, `full`,
  `resumed`), payload, rate, MB/s.
- `raw/env.txt`: host, kernel, CPUs, load average, free space, OpenSSL and Go versions, the
  commit; `raw/run.log`: the window's `quiet.sh` log and the driver's output.

## Reproducing

```sh
# on the host, with OpenSSL 4.1 at $W/opt (tag openssl-4.1.0, ./Configure --prefix=$W/opt
# --libdir=lib no-docs no-tests && make -j16 && make install_sw) and the tree at $W/src:
W=/root/m15t21 bench/results/dtls-2026-12-15/tools/build.sh
W=/root/m15t21 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t21 && ROUNDS=7 RECS=200000 HS=300 bash tools/run.sh'
```

`run.sh` refuses to start beside another DTLS bench by process name; `build.sh` builds each
tool into `$W/bin` and the Rust examples with their own `CARGO_TARGET_DIR` (`$W/t`).

## Not measured

The loopback UDP path (all in memory); DTLS 1.2 64 B records (akio's `dtls-bench` measures 1 KiB
only); DTLS 1.3 ChaCha20-Poly1305 at 64 B for OpenSSL; DTLS 1.3 resumption for the references
(OpenSSL 4.1 did not resume from `SSL_set_session` in the harness, `SSL_session_reused` stayed 0,
so that mode was removed; pion has no DTLS 1.3); other handshake shapes (RSA / Ed25519, P-256 /
P-384 groups, mutual authentication, PSK, CIDs, KeyUpdate); CPU time per operation separately from
wall time.
