# MD4 (NTLM's NT hash) against OpenSSL (M15-T30)

**Status: measured 2026-12-16 on the benchmark host in one quiet window; the numbers, the
open questions and the decision are in [report.md](report.md).** This file is the method and
the reproduction.

## What is compared

The DEV-PLAN row (section 4): **MD4** in `akio-crypto` (ADR-202, akit A331) — the NT hash of
NTLMv2 (MD4 of the UTF-16LE password, MS-NLMP NTOWFv2), the one algorithm akio-crypto keeps
for a protocol that still uses it. Its left note: "None needed: NTLM hashes one password a
login."

- **akio**: `crates/akio-crypto/examples/md4-bench.rs`, `akio_crypto::hash::Md4::digest`
  (one-shot, the way a login hashes its password).
- **reference**: [tools/openssl-md4-bench.c](tools/openssl-md4-bench.c) against the host's
  **OpenSSL 3.0.13** `libcrypto`, MD4 from its **legacy provider**
  (`OSSL_PROVIDER_load(NULL, "legacy")`, `EVP_md4()`, one-shot `EVP_Digest`); the `libssl-dev`
  headers are `apt-get download`ed and unpacked under `/root/m30/dev`, nothing installed
  system-wide. OpenSSL 3 has no MD4 in its default provider, hence the legacy provider.
- **Measurements** (each tool: one process per measurement, `ms=300`; the tools alternate
  order by round): MD4 of a **16 KiB** buffer in MB/s (the size the cryptography table's MD5
  row uses) and one MD4 of **32 bytes** — a 16-character password in UTF-16LE, one NTLM NT
  hash — in nanoseconds per digest. Both print the RFC 1320 `MD4("abc")` digest as a check
  (`a448017aaf21d8525fc10ae87aa6729d`), and the reference prints its OpenSSL version.
- 7 rounds, CPUs 2-9, one `quiet.sh` window; medians and per-round ratios in the report.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/m30`), in one `quiet.sh run` window:

```sh
bench/results/md4-2026-12-16/tools/run.sh 7
bench/results/md4-2026-12-16/tools/run.sh clean   # frees /root/m30
```

It syncs the worktree, builds `md4-bench` and the OpenSSL reference, runs `ROUNDS` (7) rounds
of one process per tool (`MS=300`) pinned to CPUs 2-9 with `fit-llm` stopped for the window,
fetches `raw/runs.tsv`, `raw/{akio,openssl}-<round>.log`, `raw/run.log`, `raw/before.txt` /
`after.txt`, the two checks, and writes the medians table (`tools/medians.py`) to
`raw/summary.md`. Locally: `cargo run --release -p akio-crypto --example md4-bench` (akio
only).

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per
measurement the load, the `fit-llm` and `qwen4` states, and the strata processes' CPU ticks
over it (`strata-cpu-pct`); a measurement is marked `CONTENDED` when `fit-llm` is active or
`qwen4` is active and the strata processes used more than 2% of a core.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## What the row needs

The row said **benchmarked: no**, **optimized: no**, with "None needed: NTLM hashes one
password a login." This run benchmarks MD4 against OpenSSL 3.0.13: 16 KiB 646.6 against
1,753.1 MB/s (akio 0.37x — OpenSSL's C is faster on bulk), one 32-byte NTLM NT hash 118.0
against 210.4 ns per digest (akio 0.56x, faster; OpenSSL's one-shot EVP_Digest allocates its
context per call). NTLM hashes one password a login, so the row is yes/yes with the
"none needed" evidence in the report; the row's left keeps that sentence and adds the
not-measured list.
