# WebAssembly plugins: decoding, validation and the interpreter — Results (M15-T11, ADR-125)

Measured on **2026-12-14** on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, `AMD Ryzen 7 7800X3D 8-Core Processor`, pinned to CPUs 2–3 matching W5's 2026-11-26 setup) inside a single `/root/akio-bench/quiet.sh run` window (`fit-llm.service` and `gnome-remote-desktop.service` stopped during the window and restored on exit; window start load average `0.05 0.39 1.20`). Five alternating rounds × 2 s per case (`before` vs `after`, reversing order each round; 150 rows total, 0 `FAILED`).

- **`before`**: `main` at `25616c01` (with M15-T11's extended `examples/wasm-bench.rs` harness; binary SHA-256 `0fbd250b57789acd7b5b75f646b96c2d8978a8120ce4868453ca8780eb87e5ee`).
- **`after`**: `team/TM1/M15-T11` at `a8774b95` (commits `0de5cdd2` + `a8774b95`; binary SHA-256 `317913d00e2e7ca3bdaec717cd89345ffdffbe9d968ba42262d27444da0c4639`).
- Raw files: [raw/rows.tsv](raw/rows.tsv), [raw/run.log](raw/run.log), [raw/env.txt](raw/env.txt), [raw/summary.md](raw/summary.md).

## Summary of findings

This pass closes the open measurement items and the three open interpreter cuts listed in the DEV-PLAN WebAssembly row after W5:

1. **All three open cuts landed (`0de5cdd2`, refined in `a8774b95`)**:
   - **Zero `Arc` clones per host call and per guest entry**: split `Store<S>` into `StoreInner<S>` + `hosts: Vec<HostFn<S>>`, passed read-only `CallCtx<'a, S>` (`hosts` + `Option<&AtomicBool>` interrupt flag) as a single pointer into `invoke`, `run`, `call_host`, and `Caller<'a, S>`, and packed `Exit::Host` into `HostCall` (`Copy`, 16 B) so `call_host` fits in registers with zero stack spills. Verified with `objdump` on `gpu51`: zero `lock` instructions in `StoreInner::invoke` and `Store::call` (down from 15 in `Store::invoke` and 3 in `Store::call`), also eliminating cross-core `Arc` refcount contention across `InstancePool` threads sharing one `Linker`.
   - **Fall-through `Fuel` hoisting and entry-fuel absorption**: `optimize_code` hoists fall-through `Instr::Fuel` backwards across pure, non-trapping straight-line instructions into the preceding `Fuel` or `BrIf*` (and drops unreachable `Fuel` after terminators), then compacts out deleted instructions in one pass; `StoreInner::invoke` charges entry `Fuel` before entering `Runtime::run`.
   - **Go resume `br_table` direct threading + dead `Const32` elimination**: redirects Go's `Const32 { d: pc_b, v: k }; Br { t: br_table }` directly to case `k`'s target (combining both blocks' fuel) and drops the dead `Const32` whenever `pc_b` is read only by that `BrTable` and overwritten on every remaining entry.
   - **Decoder fast path**: single-byte fast path for `Reader::uleb` / `Reader::sleb` with `#[cold]` multi-byte fallbacks, and borrowing `&m.types[ty]` instead of cloning `FuncType` per function.

2. **Warm guest call speedups (every runtime case improved, zero call-path regressions)**:
   - **`headers`** (fit's Go `wasip1` plugin, 4.35 MiB): **5,186 → 4,667 ns** (**0.900×**, **−10.0%**; per-round 0.874–0.938×). Now **1.33×** wazero's compiler (3,520 ns, measured in W5) — **79.4%** of the pre-W5 gap closed (9,089 → 5,068 → 4,667 ns) — and **8.9× faster** than wazero's interpreter (41,700 ns).
   - **`pw-route`** (Proxy-Wasm Go SDK `http_routing` canary route, full 5-callback lifecycle with `proxy_on_memory_allocate` re-entry): **20,353 → 17,193 ns** (**0.845×**, **−15.5%**; per-round 0.824–0.865×).
   - **`pw-pass`** (Proxy-Wasm Go SDK `http_routing` pass-through): **12,989 → 10,420 ns** (**0.802×**, **−19.8%**; per-round 0.765–0.856×).
   - **`pool`** (`headers` through 1-instance `InstancePool`, idle wake-up): **11,883 → 11,188 ns** (**0.942×**, **−5.8%**; idle hand-off `pool − headers` 6,697 → 6,521 ns).
   - **`pool-busy`** (`headers` through 1-instance `InstancePool`, 8 in flight, no idle wake-up): **6,220 → 5,688 ns** (**0.914×**, **−8.6%**; saturated hand-off `pool-busy − headers` 1,034 → 1,021 ns).
   - **`entry`**: **75.0 → 75.0 ns** (**1.000×**; an intermediate build `0de5cdd2` regressed `entry` to 78 ns due to register spills from passing `&[HostFn<S>]` and `Option<&AtomicBool>` separately; bundling them in `CallCtx` + `HostCall` in `a8774b95` restored 75.0 ns and improved `headers`/`pw-route`/`pw-pass`/`host` further).
   - **`loop`** (12,001 instructions): **6,070 → 5,549 ns** (**0.914×**, **−8.6%**).
   - **`host`** (1,000 typed host calls + loop): **23,234 → 22,371 ns** (**0.963×**, **−3.7%**); **`host-per-call`** (`(host − loop) / 1000`): **17.2 → 16.8 ns** (**0.977×**, **−2.3%**).

3. **Module load (`Module::new`) and instantiation (`instantiate` + `initialize_reactor`)**:
   - Instantiation + Go reactor `_initialize` runs faster because the reactor startup code executes the optimized instruction stream:
     - `load-inst-headers`: **3.24 → 3.05 ms** (**0.943×**, **−5.7%**).
     - `load-inst-routing`: **1.62 → 1.41 ms** (**0.871×**, **−12.9%**).
     - `load-inst-sync`: **15.27 → 15.13 µs** (**0.991×**, **−0.9%**).
   - One-time `Module::new` (decode + validate + translate + `optimize_code`) trades **+6.3% to +9.3%** compile time once per plugin load for the −10% to −20% per-request execution savings:
     - `load-mod-headers` (4,563,294 B / 4.35 MiB): **38.79 → 42.13 ms** (**1.086×**, +3.34 ms; 112.2 → 103.3 MiB/s).
     - `load-mod-routing` (2,895,769 B / 2.76 MiB): **23.32 → 25.48 ms** (**1.093×**, +2.17 ms; 118.4 → 108.4 MiB/s).
     - `load-mod-sync` (167,164 B / 0.16 MiB): **1.77 → 1.89 ms** (**1.063×**, +0.11 ms; 89.9 → 84.6 MiB/s).
   - Even at startup, an 8-instance pool of `http_routing` recovers ~1.68 ms of the 2.17 ms compile delta during instantiation alone (`8 × 0.21 ms`), and breaks even completely after ~200–300 requests.

## Detailed tables (medians of 5 alternating rounds × 2 s)

### 1. Guest call and pool hand-off (`akio-wasm calls`, ns per call)

| Case | `before` (`25616c01`) | `after` (`a8774b95`) | `after / before` | Δ | Per-round range |
|---|---:|---:|---:|---:|---|
| `headers` (fit Go guest, 8,193–8,815 insns) | 5,186 (±2.3%) | **4,667** (±2.0%) | **0.900×** | −10.0% | 0.874–0.938 |
| `pw-route` (Proxy-Wasm `http_routing`, canary) | 20,353 (±2.6%) | **17,193** (±4.0%) | **0.845×** | −15.5% | 0.824–0.865 |
| `pw-pass` (Proxy-Wasm `http_routing`, pass-through) | 12,989 (±3.8%) | **10,420** (±1.9%) | **0.802×** | −19.8% | 0.765–0.856 |
| `entry` (export returning constant) | 75.0 (±2.0%) | **75.0** (±1.3%) | **1.000×** | +0.0% | 1.000–1.014 |
| `loop` (12,001 instructions) | 6,070 (±6.5%) | **5,549** (±4.5%) | **0.914×** | −8.6% | 0.829–0.960 |
| `host` (1,000 typed host calls + loop) | 23,234 (±0.5%) | **22,371** (±2.0%) | **0.963×** | −3.7% | 0.951–0.984 |
| `host-per-call` (`(host − loop) / 1000`) | 17.2 (±2.3%) | **16.8** (±1.2%) | **0.977×** | −2.3% | 0.971–1.024 |
| `pool` (`headers`, 1 instance, idle wake-up) | 11,883 (±1.4%) | **11,188** (±0.8%) | **0.942×** | −5.8% | 0.934–0.958 |
| `pool-busy` (`headers`, 1 instance, 8 in flight) | 6,220 (±2.4%) | **5,688** (±1.5%) | **0.914×** | −8.6% | 0.883–0.937 |

### 2. Module decode/validate/translate and instantiation (`akio-wasm load`)

| Case | Size | `before` (`25616c01`) | `after` (`a8774b95`) | `after / before` | Δ | Per-round range |
|---|---:|---:|---:|---:|---:|---|
| `load-mod-headers` (`Module::new`) | 4.35 MiB | 38.79 ms (±0.4%, 112.2 MiB/s) | 42.13 ms (±0.5%, 103.3 MiB/s) | 1.086× | +8.6% | 1.081–1.088 |
| `load-inst-headers` (`instantiate` + `_initialize`) | — | 3.24 ms (±1.1%) | **3.05 ms** (±0.9%) | **0.943×** | −5.7% | 0.939–0.955 |
| `load-mod-routing` (`Module::new`) | 2.76 MiB | 23.32 ms (±0.5%, 118.4 MiB/s) | 25.48 ms (±0.4%, 108.4 MiB/s) | 1.093× | +9.3% | 1.084–1.097 |
| `load-inst-routing` (`instantiate` + `_initialize`) | — | 1.62 ms (±2.0%) | **1.41 ms** (±2.2%) | **0.871×** | −12.9% | 0.841–0.907 |
| `load-mod-sync` (`Module::new`) | 0.16 MiB | 1.77 ms (±0.3%, 89.9 MiB/s) | 1.89 ms (±0.4%, 84.6 MiB/s) | 1.063× | +6.3% | 1.060–1.069 |
| `load-inst-sync` (`instantiate` + `_initialize`) | — | 15.27 µs (±0.7%) | **15.13 µs** (±1.5%) | **0.991×** | −0.9% | 0.977–1.021 |

## Provenance and cleanup

- **Initial aborted run** (`06:18:44Z`): discarded immediately after SHA-256 verification showed `wasm-bench-before` and `wasm-bench-after` were byte-identical (`0fbd250b...`) because `on-host-build.sh` initially shared one `CARGO_TARGET_DIR` across `src-before` and `src-after`. Fixed `on-host-build.sh` to build in isolated target directories (`target-before` / `target-after`) with an explicit `cmp -s` guard and SHA-256 logging inside `on-host.sh`.
- **Intermediate run** (`06:24:50Z`, `0de5cdd2`): confirmed distinct SHA-256s and strong call-path speedups (`headers` 0.915×, `pw-route` 0.871×, `pw-pass` 0.821×), but flagged a +4 ns `entry` regression (74 → 78 ns) caused by extra argument registers in `invoke` / `call_host`. Refined in `a8774b95` (`CallCtx` + `HostCall`, streamlined `optimize_code`).
- **Final recorded run** (`2026-12-14T06:36:46Z`–`06:41:54Z`, `base=25616c01` vs `head=a8774b95`): 150/150 rows clean, 0 `FAILED`, distinct SHA-256s recorded in `raw/run.log`.
- **Host cleanup (Rule 19)**: ran `bench/results/wasm-2026-12-14/tools/run.sh clean`; verified `/root/t11` deleted (`test ! -e /root/t11`), `df -h /` back to `69G` free (`85%`), and both `fit-llm.service` and `gnome-remote-desktop.service` `active`.
- **Not measured here**: end-to-end gateway integration (`akit`'s `wasm` scenario, which lives in the `akit` repository) and `JobHandle` per-job cancel overhead (`ADR-218`, tracked in its own DEV-PLAN row).
