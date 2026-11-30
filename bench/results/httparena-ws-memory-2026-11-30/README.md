# HttpArena resident memory A/B (ADR-210, 2026-11-30)

Six builds of the HttpArena entry, all akio `4eedcbd6`, work stealing, run on gpu51 with
HttpArena's `scripts/benchmark.sh` (profiles latency-10k, baseline, json-comp, json-tls, async),
3 rounds with the order rotated, each round alone under `quiet.sh run` (`tools/drive.sh`,
`tools/round.sh`; `tools/sampler.sh` sampled the container's cgroup `memory.stat` and
`AnonHugePages` every 0.5 s into `*.mem`).

| Variant | Entry | Image | akio |
|---|---|---|---|
| akio-wsm0 | as in the 2026-11-30 run (`.threads(threads)` on every listener) | as run | `4eedcbd6` |
| akio-wsm1 | as run | `ENV MIMALLOC_ALLOW_THP=0` | `4eedcbd6` |
| akio-wsm2 | TCP listeners share one group (`io_threads`) | as run | `4eedcbd6` |
| akio-wsm3 | shared | THP off | `4eedcbd6` |
| akio-wsm4 | as run | as run | `4eedcbd6` + ADR-210's lazy read buffer |
| akio-wsm5 | shared (`tools/akio-entry-main.rs`) | THP off (`tools/Dockerfile.akio-wsm5`) | + ADR-210 |

`raw/rows.txt`: each round's best run per variant and profile. `raw/logs.tar.gz`: the
`benchmark.sh` logs, cgroup samples and restored sysctls of each round. Summary: ADR-210 and
docs/BENCHMARKS.md, "Resident memory".
