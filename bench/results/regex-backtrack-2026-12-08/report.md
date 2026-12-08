# M15-T10: a bounded backtracker for regex groups (ADR-115)

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44), `codec-bench
captures` pinned to CPU 2, under `quiet.sh`, base `825835a0` (main) against the same tree with
the bounded backtracker. Three alternating rounds, each row 1,000,000 calls (`captures`) or
500,000 (`replace_all`) on the 44-byte path `/api/v2/users/48213/orders/2026-11-14/items`.
Scripts: [tools/](tools/); output: [raw/ab.log](raw/ab.log).

**Answer: `captures` 3.0–5.1× and `replace_all` 2.2–2.9× faster; against the `regex` crate on
the same run, 1.05–1.87× (was 5.4–6.3×) and 1.58–1.64× (was 3.6–4.6×).**

Medians of the three rounds (`regex` is the median of all six runs):

| Case | base | new | speedup | regex | new / regex |
|---|---:|---:|---:|---:|---:|
| captures, 2 groups | 1,259 ns | 280 ns | 4.5 | 201 ns | 1.39 |
| captures, 3 named groups | 835 ns | 164 ns | 5.1 | 156 ns | 1.05 |
| captures, 2 groups (unanchored pairs) | 818 ns | 271 ns | 3.0 | 145 ns | 1.87 |
| replace_all `<$1>` | 2,064 ns | 942 ns | 2.2 | 575 ns | 1.64 |
| replace_all `${2}:${1}` | 1,931 ns | 662 ns | 2.9 | 420 ns | 1.58 |

## What changed

- `crates/akio-regex/src/backtrack.rs`: Go's `backtrack.go` / the `regex` crate's bounded
  backtracker over the capturing program. Depth first, the preferred branch of each split first,
  so the first `Match` reached is the leftmost-first match; one visited bit per (position,
  instruction) keeps it linear. Used when instructions × (text length + 1) ≤ 256 Ki bits, the
  Pike VM otherwise. The visited set is position-major and only the part a search used is
  cleared, so `replace_all`'s repeated searches cost what they visit.
- `find`, `captures` and `replace_all` go through it; `replace_all` reuses one set of slots.
- Same answers as the Pike VM: in-crate differential tests (hand-written and 400 generated
  patterns on every `ab` subject up to 5 characters, every start), and the `regex_search` fuzz
  target compares the two.

## What is left

The unanchored cases try each start position in turn; the `regex` crate first finds the match
with its lazy DFA and runs the backtracker on the match alone. akio's DFA answers only whether
there is a match. Not worth it now: no hot path in akio uses groups.
