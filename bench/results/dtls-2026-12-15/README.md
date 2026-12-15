# M15-T21: DTLS records and handshakes against OpenSSL and pion

**Run 2026-12-15 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row said the reference comparison was missing; this
directory holds the three in-memory tools, the raw rows and the report.

## What was compared

- `akio`: `crates/akio-dtls/examples/dtls-bench.rs` (DTLS 1.2 records) and `dtls-hs-bench.rs`
  (DTLS 1.2 / 1.3 full handshakes, DTLS 1.3 resumption, DTLS 1.3 records), unchanged, the same
  examples the row's earlier A/Bs used. Its handshakes set `with_hello_verify(false)`.
- `openssl`: [tools/openssl-bench.c](tools/openssl-bench.c) against **OpenSSL 4.1.0** (tag
  `openssl-4.1.0`, built from source on the host into `/root/m15t21/opt`; the host's OpenSSL
  3.0.13 has no `BIO_s_dgram_mem`, which the in-memory transport needs): two `SSL` objects on a
  pair of datagram memory BIOs, ECDSA P-256 self-signed, ECDHE, AES-128-GCM and
  ChaCha20-Poly1305, DTLS 1.2 and 1.3; both ends in sequence on one thread;
  `SSL_OP_COOKIE_EXCHANGE` off (no HelloVerifyRequest).
- `pion`: [tools/pion-bench](tools/pion-bench) against **pion/dtls v3.1.15**, Go 1.27.4: two pion
  `Conn`s on in-memory `net.PacketConn`s (datagrams through channels). Its client and server are
  goroutines on **one OS thread** (`runtime.GOMAXPROCS(1)`; the Go runtime keeps its own
  background threads), and its server sets `InsecureSkipVerifyHello` so it sends no
  HelloVerifyRequest — the same handshake shape as the other two. **pion v3 is DTLS 1.2 only**,
  so every DTLS 1.3 row is akio against OpenSSL.

One process, no sockets, one OS thread at a time; 7 rounds, 200,000 records per record
measurement, 300 handshakes per handshake measurement; the tools' jobs rotate every round, so the
`akio`/reference ratios are same-run. Medians with min-max over the rounds are in the report.

## Host state during the window

Under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, power profile `performance`, all restored on exit; `fit-llm` restarted itself
afterwards). The load average recorded with every row was **0.15-0.44**: the host was otherwise
idle — no container, no other bench or cargo build. Three earlier runs of this comparison were
discarded and are kept under [raw/superseded](raw/superseded), not averaged with the published
one: `a-container` (load 1.75-2.24, a foreign Docker container `infallible_wiles` running
`go mod download`), `b-fit-llm` (load 1.12-3.06, `fit-llm`'s inference process came back during
it) and `c-build-tail` (load 1.50-1.76, the tail of the build that had just finished); the first
two also measured pion with a HelloVerifyRequest and more than one OS thread, before the
`InsecureSkipVerifyHello` and `GOMAXPROCS(1)` settings of "What was compared". The host's disk
was 50G free before the window and 50G at close; `/root/m15t21` was removed at close.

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
tool into `$W/bin` and the Rust examples with their own `CARGO_TARGET_DIR` (`$W/t`). Let the
load average settle after the build before starting the run (the `c-build-tail` run was taken
right after a build and its rows' load was 1.50-1.76).

## Not measured

The loopback UDP path (all in memory); DTLS 1.2 64 B records (akio's `dtls-bench` measures 1 KiB
only); DTLS 1.3 ChaCha20-Poly1305 at 64 B for OpenSSL; DTLS 1.3 resumption for the references
(OpenSSL 4.1 did not resume from `SSL_set_session` in the harness, `SSL_session_reused` stayed 0,
so that mode was removed; pion has no DTLS 1.3); other handshake shapes (RSA / Ed25519, P-256 /
P-384 groups, mutual authentication, PSK, CIDs, KeyUpdate); CPU time per operation separately from
wall time.
