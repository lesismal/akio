# ADR-206: gzip's CRC-32 on CPU instructions and a reset that keeps the hash table

English | [简体中文](206-deflate-crc-and-reset.zh-CN.md)

Status: accepted (2026-11-30). Item 8 of the 2026-11-30 HttpArena report
(`bench/results/httparena-2026-11-30/report.md`, section 7).

## Context

HttpArena's `json-comp` profile asks for 25, 40 or 50 items of a JSON dataset with
`Accept-Encoding: gzip, br`, 25 requests per connection. The akio entry compresses with
akio-http's `compress` middleware at gzip level 1; aegon, which led the profile, uses libdeflate
at level 1. akio-steal answered 222k req/s and aegon 247k (−9%).

A microbenchmark of the three response bodies (4,190, 6,707 and 8,372 bytes, built as the entry
builds them) against libdeflate 1.26 (the `libdeflater` crate), all built with
`-C target-cpu=native` as the entry is, on the benchmark host (µs per body for 25 / 40 / 50
items, median of three alternating rounds):

| | µs | bytes |
|---|---|---|
| akio level 1 (zlib-ng's `quick`) | 7.27 / 10.98 / 9.97 | 1,266 / 1,828 / 2,198 |
| libdeflate level 1 | 8.17 / 10.73 / 12.53 | 1,012 / 1,421 / 1,696 |

akio's match finder was not slower; two fixed costs were:

- **CRC-32.** The gzip trailer's CRC-32 was computed with slicing-by-8 tables: 1,471 / 2,375 /
  2,968 ns per body, against libdeflate's 57 / 89 / 110 ns (PCLMULQDQ folding), 20–30% of the
  whole body. akio-crypto already had a CRC-32 on PCLMULQDQ (x86-64) and the CRC32 instructions
  (aarch64), chosen at run time.
- **Reset.** akio-http keeps one compressor per thread, format and level and resets it before
  each body (commit 2ef83415; only the output `Vec` is new per response). The reset cleared the
  hash table by hashing every position of the previous body again, or by zeroing the whole
  128 KiB table after 8 KiB: about 0.3 ns per byte of the previous body.

Level 1's output was 25–30% larger than libdeflate's, because `quick` writes the fixed Huffman
code. The public leaderboard scores this profile on bandwidth too (requests per second times the
square of the best size over the entry's), but the report's composite, and the gap to close, is
in requests per second.

## Decision

All in akio-deflate, still `#![forbid(unsafe_code)]` with no third-party dependency:

1. **CRC-32 from akio-crypto.** `akio_deflate::Crc32` keeps its API and calls
   `akio_crypto::crc::Crc32`, which gained `from_value` (and `Crc32c::from_value`) to continue
   from a finished value. akio-deflate now depends on akio-crypto (no dependencies of its own);
   every user of akio-deflate already depended on it.
2. **A reset does not clear the hash table.** The next stream starts in the window after the
   end of the previous one (`base`), and candidates at or before `floor` (the start of the
   stream, or the last full flush) are none. A stream whose data would reach past the first half
   of the window is moved to its beginning first (`rebase`: the window contents, the positions in
   `head` and `prev`, and `prev`'s slots, rotated by the shift); when nothing of it has been
   taken yet, the table is cleared instead and it starts at the beginning. From then on positions
   are exactly those of a fresh compressor, so the output never depends on earlier streams: a
   reset compressor writes the same bytes as a new one (`reset_compressor_matches_a_fresh_one`
   checks every level and window size, whole and in pieces, with full flushes, across streams
   from 0 bytes to 140 KB). A `Flush::Full` moves `floor` instead of clearing the table.
3. **Level 1 stays zlib-ng's `quick`.** Its output is unchanged, byte for byte.

The bit writer of the dynamic-code levels also takes the distance code from the symbol buffer
(stored there when the match is found) and each literal's code and length from one table.

## Alternatives measured

A level 1 as libdeflate's (greedy, dynamic Huffman codes) was built and measured. On the three
bodies (same microbenchmark, µs / bytes):

| Candidates | Inner strings of matches inserted | µs | bytes |
|---|---|---|---|
| 1 | all | 8.87 / 12.58 / 14.89 | 1,029 / 1,450 / 1,749 |
| 1 | matches ≤ 16 | 7.58 / 10.30 / 12.18 | 1,030 / 1,457 / 1,758 |
| 1 | matches ≤ 8 | 6.57 / 8.71 / 10.17 | 1,040 / 1,479 / 1,782 |
| 2 | all | 9.09 / 13.03 / 15.67 | 1,013 / 1,417 / 1,689 |
| 2 | matches ≤ 16 | 7.76 / 10.65 / 12.50 | 1,016 / 1,429 / 1,698 |
| 2 | matches ≤ 8 | 6.77 / 9.06 / 10.64 | 1,030 / 1,454 / 1,728 |

(One build reading both settings at run time, which costs a little; libdeflate 8.25 / 10.83 /
12.64 µs in the same runs. As built, two candidates and matches ≤ 16 took 7.67 / 10.44 / 12.18
µs for 1,016 / 1,430 / 1,699 bytes: faster than libdeflate at its size.)

HttpArena `json-comp` on gpu51, akio-steal (main 4eedcbd6) against copies built with each
change, three rounds in rotating order, req/s at 4096 / 16384 connections (median) and bytes per
response from the reported bandwidth:

| Entry | req/s | vs akio-steal | bytes per response |
|---|---|---|---|
| akio-steal | 220.4k / 213.3k | | 1.83 KB |
| + CRC-32 only (`quick` kept) | 239.4k / 232.8k | +8.6% / +9.1% | 1.83 KB |
| + greedy, 1 candidate, matches ≤ 8, 14-bit table | 229.0k / 223.1k | +3.9% / +4.6% | 1.51 KB |
| + greedy, 2 candidates, matches ≤ 16 (all of the above) | 204.7k / 200.3k | −7.1% / −6.1% | 1.46 KB |

The dynamic-code level 1 cost more in the server than in the microbenchmark (it touches `prev`,
the symbol buffer and the Huffman tables besides the window and `head`), so it lost requests per
second, while its 20% smaller responses would score about +46% on the bandwidth-squared board.
The gap to close is in requests per second, so level 1 stays `quick`; a dynamic-code level 1
(or the entry choosing level 2) is left for a decision on the bandwidth score.

## Consequences

- With both changes the entry answered 274.2k / 262.6k req/s at 4096 / 16384 connections
  against akio-steal's 222.5k / 215.3k (+23.2% / +22.0%, three alternating rounds), above
  aegon's 247k / 235k in the report. A body takes 3.79 / 5.44 / 6.53 µs instead of 7.37 / 11.18 /
  10.15 µs, about half of libdeflate's 8.30 / 10.90 / 12.68 µs, for 25–30% more bytes.
- The CRC-32 of a 4–8 KiB body takes 79–130 ns instead of 1.5–3.0 µs, for every gzip user
  (akio-http, akio-grpc's `gzip`) and the gzip decoder's check.
- A reset costs nothing in the common case; once per 32 KiB of streams the 128 KiB table is
  filled with zeros. permessage-deflate without context takeover gains the same.
- Output is unchanged at every level (the existing interop and ratio tests, and the new reset
  test).
