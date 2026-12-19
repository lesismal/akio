# M15-T56: KCP bulk with FEC (2026-12-19)

**Status: measured and adopted on `gpu51` under `quiet.sh`; every KCP cell improves or is level
within noise (plain bulk 0.997×, plain echo 0.989×), and candidate beats kcp-go v5 in every bulk
and echo cell.** Base `main`
`dd1bf4fcfc`, candidate code `394378cfd`, 3 rotating rounds × 5 bulk + 5 echo cells × 3
variants in one quiet window. See [report.md](report.md) for the tables, diagnosis and
reproduction command; raw logs and the per-run `RcvbufErrors` deltas are in
[raw/](raw/), and the no-batch ablation that isolates the FEC send batching is in
[raw-no-batch/](raw-no-batch/).

Headline medians: bulk aes+FEC 10/3 **1164 → 2372 Mbit/s (2.038× main, 1.455× kcp-go)** with
`RcvbufErrors` **16,008 → 0** and retransmits **212,130 → 0**; bulk none+FEC 10/3 **2137 →
4119 Mbit/s (1.927× main, 1.852× kcp-go)** with `RcvbufErrors` **11,212 → 0**. Plain bulk is
0.997× and plain echo 0.989× (both level); every other bulk/echo cell improves. Zero public
API changes; kcp-go interop (all crypt/FEC combinations, both directions, drop-every-7th relay)
passed.
