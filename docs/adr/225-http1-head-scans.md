# ADR-225: HTTP/1 head parser: byte-class scans in akio-buf, SSE2/AVX2 on x86_64, one pass over names and the head text

English | [简体中文](225-http1-head-scans.zh-CN.md)

Status: accepted (2026-12-02). DEV-PLAN row "HTTP/1 head parser, HPACK", the head parser.

## Context

`akio_ws::http1` (the head parser behind akio-http's HTTP/1 server and client) took 1.05–1.12× of
httparse's time on whole heads (gpu51, `tools/codec-bench`). It sits on the HTTP/1.1 hot path:
h1-user-path measured akio at about 900 more user cycles per request than aegon on the
baseline profile. A profile of the codec bench showed the field loop itself at about the same
cost as httparse's (about 22% each). The extra time was elsewhere:

- `str::from_utf8` over the whole head (5.3%), for the `text` view akio-http uses;
- `split_fields` (4.2%), a second pass that cut each `name: value` line apart after the first
  pass had found its ends;
- the scans ran 8 bytes at a time in safe SWAR, while httparse uses SSE4.2/AVX2 on x86_64.

`akio-ws` is `#![forbid(unsafe_code)]`, so vector code cannot live there.

## Decision

1. **A new module `akio_buf::scan`** (`#[doc(hidden)]`, for akio-ws) holds the byte-class
   scans: `visible_end` (a request target: `0x21..=0x7e`), `value_end` (a field value: anything
   but a control byte other than HTAB, or DEL), `find_lf`, plus `tchar_str` and `visible_str`,
   which return a token or a target as `&str`, and `text`, which returns the head as `&str` when
   it is ASCII. Each result is exact: every path returns the same index.
2. **x86_64**: SSE2 (in the x86_64 baseline, so no detection) for the first two 16-byte blocks
   of a run, inline. Most runs (field values, targets) end there. A run still going after 32
   bytes with at least 64 bytes left calls an AVX2 loop, chosen by `is_x86_feature_detected!`
   (cached by std). The comparisons are unsigned through `min_epu8`/`max_epu8`, so one
   classifier is a handful of instructions and needs nothing past SSE2; SSE4.2's `pcmpistri`
   was not needed.
3. **aarch64 and everything else**: SWAR, 8 bytes at a time in a `u64`, in safe code, as before.
   A NEON version was written and measured slower on these runs (10–40 bytes): turning a
   128-bit compare into a byte index (`shrn` + `ctz`) costs more than the word test. Miri runs
   the SWAR path too.
4. **One pass.** `fields()` stores each `Header { name, value }` as it scans; `split_fields` is
   gone. Names and methods come out of the token scan as `&str` (`from_utf8_unchecked` on bytes
   just checked against the tchar table, all ASCII), targets out of the visible scan. The whole
   head's `text` is built only when the caller wants it (`parse_request_inner(.., want_text)`),
   with an ASCII check (`is_ascii` behind a vector prefix on x86_64) before falling back to
   `from_utf8`.

The grammar is unchanged: RFC 9112 as httparse reads it.

## Consequences

Same-run A/B on gpu51 (Ryzen 7 7800X3D) through `quiet.sh`, `tools/codec-bench`, three rounds
of each build in alternation, CPU 2, ratio to httparse in the same process:

| Head (CPU 2, ns) | `main` | this ADR | httparse |
|---|---:|---:|---:|
| request, 1 header | 62.4, 1.07–1.08× | 54.7, 0.93–0.97× | 58.0 |
| request, browser-like, 11 headers | 180.4, 1.06–1.08× | 143.0, 0.86–0.87× | 166.6 |
| response, 7 headers | 127.1, 1.09–1.13× | 109.8, 0.96–0.97× | 113.8 |
| browser-like request in 16-byte reads (resumed) | 1,778, 0.45–0.46× | 1,766, 0.46× | 3,866 (re-parsed) |

An earlier same-run with SWAR on x86_64 too (decision 3's path) gave 0.92–0.95×, 0.90–0.91× and
0.94×: a little ahead on the short heads, behind on the browser-like one, which is the common
shape, so x86_64 keeps the vector path.

On macOS (Apple M-series, aarch64, SWAR and the one-pass changes): 1 header 0.92–0.96×,
browser-like 0.84×, response 0.70×.

HttpArena on gpu51 (`scripts/benchmark.sh`, event-loop entries built from `main` and from this
branch, two rounds with the order swapped, through `quiet.sh`, best of each run):

| Profile | `main` | this ADR | change |
|---|---:|---:|---:|
| baseline | 1,262,893 / 1,267,774 req/s | 1,272,264 / 1,277,316 req/s | +0.7–0.8% |
| pipelined | 8,393,763 / 8,426,976 req/s | 8,568,883 / 8,583,196 req/s | +1.9–2.1% |

Baseline gains less because a request is a small share of its cost there (one read and one
write per request); pipelined parses many heads per read.

- `unsafe` grows by one reviewed module in akio-buf, `scan` (the SSE2/AVX2 intrinsics and two
  `from_utf8_unchecked` calls on bytes just found to be ASCII). `docs/unsafe-review.md` lists
  it; `tools/unsafe-inventory.py --check` passes. akio-ws stays `#![forbid(unsafe_code)]`.
- Tests:
  - `akio_buf::scan`: every byte value at every position of buffers up to 100 bytes (lengths
    on each side of 16, 32 and 64, so the SSE2, AVX2 and byte-loop paths all run), from
    several starts, against a byte-loop reference for all three scans; two stopping bytes at
    every pair of positions; tokens, targets and `text` against their definitions; the tchar
    table against RFC 9110's list.
  - `akio-ws/tests/http1_httparse.rs`, a differential test against httparse (dev-dependency
    only): 200,000 random requests and responses (valid ones, wild bytes, LF-only and bare-CR
    line ends, leading empty lines, cut at random points), and a list of edge heads with every
    truncation of each. Complete heads always parse to the same method, path, version, status,
    reason and fields, or are rejected by both. The only difference is when an invalid head
    that has not fully arrived is rejected: akio rejects a target byte outside the class at
    once, where httparse waits for more; httparse rejects a partial `HTTP/2` version early,
    where akio waits for the whole version. Both reject the whole head.
  - The four HTTP/1 fuzz targets (`http1_request`, `http1_server`, `http1_client`,
    `http1_chunked`), five minutes each: 9.4 million runs, no finding.

## Alternatives considered

- **SSE4.2 `pcmpistri` with ranges**, as httparse does. Its latency is higher than a
  `min`/`max` compare and movemask, and the classes here are two ranges at most.
- **AVX2 from the first byte.** Measured slower on short heads: the detection check and the
  call into a `#[target_feature]` function (which cannot be inlined into baseline code) cost
  more than they save on runs of 10–30 bytes.
- **NEON on aarch64.** Kept out after measurement (decision 3).
- **Compiling akio with `-C target-cpu`** to inline AVX2. Not something a library can require.
