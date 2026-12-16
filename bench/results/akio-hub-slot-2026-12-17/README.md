# M15-T45: The hub tells when a stream's slot is free

**Run 2026-12-17 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-198, akit A312) had no benchmark; its left: "None needed: a
stream's removal returns a `bool`; the hook runs only when set, outside the hub's locks." The
hub's `on_stream_removed` (A312) is `59b5b1ef2`, on main (its hub.rs is the same on main — the only
later change is the ADR number in comments); base = `59b5b1ef2^` (not main), feat = `59b5b1ef2`.

## What was measured

- New example `crates/akio-media/examples/hub-bench.rs` (same file in both trees except the base
  one's `hook` mode, which refuses — the base has no `on_stream_removed` field): publish a path and
  drop the publisher — one publish + one removal a cycle — over 1024 rotating paths, 1 s, CPUs 2-9;
  `cycles` = hook unset (`None` check), `hook` = counting hook set.
- 4 rounds × 3 rows (base cycles, feat cycles, feat hook) = 12 rows, short per-row processes with
  the resumable split driver, one quiet window; quiet.state present and fit-llm inactive
  before/after every row; 1 of 12 rows contended (other 14,176 ms/s) and excluded.

## Result

~4.81–4.87M cycles/s. cycles feat/base **0.9887** (0.9440–0.9912, n=3); hook/cycles feat
**0.9943** (0.9889–1.0350, n=4); hook called exactly once per removal (its count = cycles on every row; the `per_s` column is cycles ÷ elapsed with elapsed one cycle over 1 s, so one below the count). The
unset-hook check and the `bool` are free within the noise; the hook is ~0.6% of a cycle. No
production change; nothing to optimise. Not measured: other removal triggers (waiting subscribers,
the timer), fan-out/packets, a heavier hook, lock contention, many threads/hubs, the
akio-media server paths. Details in [report.md](report.md).

## Files

- `tools/`: `row.sh`, `driver.sh`, `window.sh`, `go.sh`.
- `raw/`: `rows.tsv`, `env.txt`, `row.log`, `run.log`, `go.log`, `driver.log`.

## Reproducing

The two trees have to exist at `$W/tb` and `$W/tf` before `go.sh` can run. `tools/on-host-build.sh`
(run on the machine with the git checkout, from the repo root) does that whole setup: it
`git archive`s **base `59b5b1ef2^`** and **feat `59b5b1ef2`** into a temp dir, copies this branch's
`crates/akio-media/examples/hub-bench.rs` into both trees, replaces the **base** copy's `hook`
mode with a refusal (the base tree has no `HubConfig::on_stream_removed` — the one harness
difference), rsyncs the trees, the branch source and these tools to gpu51 and builds `hub-bench`
in release for both (`--release -p akio-media --example hub-bench`). Run by hand, the same steps:

```sh
# on the Mac, from the repo root
T=$(mktemp -d); mkdir -p $T/base $T/feat
git archive '59b5b1ef2^' | tar -x -C $T/base
git archive 59b5b1ef2 | tar -x -C $T/feat
cp crates/akio-media/examples/hub-bench.rs $T/feat/crates/akio-media/examples/hub-bench.rs
cp crates/akio-media/examples/hub-bench.rs $T/base/crates/akio-media/examples/hub-bench.rs
# then edit $T/base/.../hub-bench.rs: replace the `if mode == "hook" { ... }` body with a refusal
# (the base has no `on_stream_removed`), or use tools/on-host-build.sh, which does it for you
rsync -a $T/base/ root@192.168.1.3:/root/m15t45/base/; rsync -a $T/feat/ root@192.168.1.3:/root/m15t45/feat/
ssh root@192.168.1.3 'cd /root/m15t45/base && CARGO_TARGET_DIR=/root/m15t45/tb cargo build -q --release -p akio-media --example hub-bench &&
                       cd /root/m15t45/feat && CARGO_TARGET_DIR=/root/m15t45/tf cargo build -q --release -p akio-media --example hub-bench'
# on gpu51
W=/root/m15t45; O=$W/out-1; mkdir -p $O
head -1 tools/../raw/rows.tsv > $O/rows.tsv   # the header of raw/rows.tsv
setsid nohup bash tools/go.sh $O < /dev/null > /dev/null 2>&1 &
```

`go.sh` opens `quiet.sh` windows until the resumable driver (`driver.sh` → `window.sh` →
`row.sh`) has written the 12 rows (each row `taskset -c 2-9 hub-bench <mode> 1 1024`, base at
`$W/tb`, feat at `$W/tf`).
