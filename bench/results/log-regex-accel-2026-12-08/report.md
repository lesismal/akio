# M15-T13: accelerated DFA states for log-filter regexps

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44), `codec-bench`
pinned to CPU 2 under `quiet.sh`, base `6080101e` (main) against the same tree with the change.
Five alternating rounds, medians ([tools/medians.py](tools/medians.py)); `regex` is the median of
all ten runs. `logregex`: unanchored `is_match` on an 86-byte log line; `regex`: the router's
whole-segment constraints.

**Answer: log-filter searches take 0.35–0.74 of their time (the no-match alternation 85.6 →
42.5 ns, `\b\d+ms\b` 85.6 → 63.3 ns); route constraints unchanged (0.96–1.02); compiling 8–10%
slower on small patterns. Against `regex`, akio is now faster or level on five of the eight log
cases; the literal alternation without a match (2.7×) and `\b\d+ms\b` (1.95×) still trail its
SIMD literal prefilters.**

| Case | base, ns | new, ns | new / base | regex, ns | new / regex |
|---|---:|---:|---:|---:|---:|
| `connection reset` (literal) | 7.4 | 6.9 | 0.93 | 12.2 | 0.56 |
| `timeout\|refused\|unreachable`, no match | 85.6 | 42.5 | 0.50 | 15.6 | 2.73 |
| `(?i)CONNECTION (reset\|refused)` | 63.5 | 36.5 | 0.58 | 83.0 | 0.44 |
| `\b\d+ms\b` | 85.6 | 63.3 | 0.74 | 32.4 | 1.95 |
| `conn \d+\.\d+\.\d+\.\d+:\d+` | 30.4 | 20.2 | 0.66 | 35.5 | 0.57 |
| `[ab]*a[ab]{12}c` (DFA capped) | 85.6 | 30.0 | 0.35 | 27.1 | 1.11 |
| `timeout\|refused\|unreachable`, UTF-8, no match | 85.9 | 48.5 | 0.57 | 15.6 | 3.10 |
| `(?i)réinitialisée`, UTF-8 | 76.2 | 52.1 | 0.68 | 53.2 | 0.98 |
| compile `connection reset` | 15,266 | 16,661 | 1.09 | 2,011 | 8.29 |
| compile `(?i)CONNECTION (reset\|refused)` | 24,575 | 26,959 | 1.10 | 56,354 | 0.48 |
| compile `\b\d+ms\b` | 100,408 | 100,502 | 1.00 | 38,481 | 2.61 |
| route `[0-9]+` on "1234567" | 5.7 | 5.8 | 1.02 | 15.4 | 0.38 |
| route `\d{4}-\d{2}-\d{2}` | 7.5 | 7.6 | 1.01 | 16.6 | 0.46 |
| route `[a-z0-9_-]{3,16}` | 10.5 | 10.5 | 1.00 | 19.4 | 0.54 |
| route `(?:v[0-9]+\|latest)` | 5.5 | 5.5 | 1.00 | 14.2 | 0.39 |
| route `[0-9]+` on "12345x" | 5.2 | 5.0 | 0.96 | 12.6 | 0.40 |
| route compile `\d{4}-\d{2}-\d{2}` | 7,162 | 7,757 | 1.08 | 110,500 | 0.07 |

## What changed

`crates/akio-regex/src/exec.rs`. The DFA's step is a load of the next state that depends on the
previous one, about 1 ns a byte. After the DFA is built, families of states that most bytes keep
in the family are found:

- the start states of an unanchored search (pending `{0}`, one per previous character
  category): a byte no match can start with leads from each to the one of its own category;
- any other state that loops on at least 32 of the 128 ASCII bytes.

Each family gets a 128-entry table: the state after each skippable byte, or stop. Transitions
into a family carry its number in the bits above the state index, so the tight loop's single
`> ROW` compare catches both them and the sentinels (match, dead, not built); the skip loop then
runs without the dependent load. Non-ASCII bytes always stop it.

## Runs

1. [raw/run1-shared-loop.log](raw/run1-shared-loop.log): first version, one loop with the
   family check on every byte. Log cases as above, but route cases 1.19–1.32× slower, and
   `captures` unchanged (1.01–1.02, not hot).
2. [raw/run2-tight-inner-loop.log](raw/run2-tight-inner-loop.log): the inner loop as before,
   families handled outside it. Route cases still 1.19–1.27×: the shared `Dfa::run` was compiled
   as a call (`bl` in the assembly), its result going through memory.
3. [raw/run3-inlined.log](raw/run3-inlined.log): `#[inline(always)]`; the table above.

## Correctness

Tests in `exec.rs`: the log patterns get accelerated start states, a pattern where almost every
byte starts a match does not, and the DFA (whole and fed in pieces of 1–7 bytes) agrees with the
NFA alone for 16 patterns (anchors, `(?m)`, `\b \B`, non-ASCII) on a few thousand slices of an
ASCII and a UTF-8 log line. The fuzz targets `regex_search` and `regex_match` compare `is_match`
with the NFA and with `regex`.

## What is left

`regex` finds `t`/`r`/`u` (and `ms` for `\b\d+ms\b`) with SIMD literal searches; akio-regex is
`forbid(unsafe_code)` and has no SIMD. Log filters only: no hot path.
