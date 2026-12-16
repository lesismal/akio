# M15-T43: A client response's server chain; the certificate a client refused

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-193, akit A277) is benchmarked (plaintext, 2026-11-29) and
not optimized; the left said the A/B is plaintext (an `Option` clone per response) while over TLS
it clones an `Arc` per response, not measured on its own. This directory closes that: both paths
measured.

## What was measured

- base `932474df2` (the tree ADR-193 was written against, not main) vs feat `d299b1823` (the
  feature, on main), the same `client-bench.rs` in both trees plus a TLS mode
  (`AKIO_CLIENT_TLS=1`: self-signed ECDSA P-256 cert for localhost, `Tls::server` in-process,
  `Client::with_tls` for h1, `H2Client::dial_blocking(…, Some((cfg,"localhost")), …)` + ALPN h2 for
  h2; plaintext default unchanged). TLS 1.3, default suites, no tickets/early data/ALPN on h1; the
  handshake is in the unmeasured warm-up; `client-bench 2 64 2 <epoll|uring> <h1|h2> 0`, CPUs 2-9.
- 4 rounds × 2 trees × 8 combinations (h1/h2 × epoll/uring × plaintext/TLS) = 64 rows, short
  per-row processes with the resumable split driver, one quiet window; `quiet.state`/fit-llm
  sampled before/after every row (present/inactive, no lost row); **14 of 64 rows contended**
  (other 85–19,792 ms/s, an external session) and excluded, the other 50 used.

## Result

No measured win: plaintext feat/base 1.004 / 0.957 / 0.999 / 0.993 and TLS 0.999 / 1.010 / 0.996 /
0.936 (h1/h2 × epoll/uring; n=2–4). The `Arc` clone per response is not visible over TLS (three of
four TLS cells 0.996–1.010; CPU ns/req 0.991–1.015); the two cells away from 1 — plaintext h1
io_uring 0.9565 (n=3) and TLS h2 io_uring 0.9355 (n=2) — are reported, not attributed. The refused-certificate path is not measured (every handshake succeeds). No
production change; details and the unmeasured list in [report.md](report.md).

## Files

- `tools/`: `row.sh`, `driver.sh`, `window.sh`, `go.sh` (the split/resumable runner).
- `raw/`: `rows.tsv`, `env.txt`, `row.log`, `run.log`, `go.log`.

## Reproducing

```sh
W=/root/m15t43; O=$W/out-1; mkdir -p $O
head -1 tools/../raw/rows.tsv > $O/rows.tsv
setsid nohup bash tools/go.sh $O < /dev/null > /dev/null 2>&1 &
```

## Not measured

The refused-certificate path (RefusedCertificate, ClientError::Tls, a pin mismatch, a refused
OCSP staple); TLS 1.2, kTLS, resumption/0-RTT, post-quantum, client certs, other suites/certs,
other servers; large responses; HTTP/3/WebSocket/proxies; the cause of the 14 contended rows.
