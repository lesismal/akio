# ADR-221: A JSON writer without dependencies in akio-http

English | [简体中文](221-json-writer.zh-CN.md)

Status: accepted (2026-12-01). Item 4 of the EventLoops follow-ups to the 2026-12-01 HttpArena
report (`json-h2c`, where akio-evloop scored 0.861 of aegon).

## Context

`json-h2c` sends `GET /json/{count}?m=M` over HTTP/2 cleartext: the first `count` items of a
dataset, each with a computed `total`, serialized per request. Profiling akio and aegon on gpu51
under the same load (`h2load`, 1,024 connections, 32 streams each, `perf` on the server) showed the
gap was not in akio:

- **JSON was 61% of akio's samples** against 42% of aegon's. Per request akio spent 7.09 µs, of
  which 4.35 µs was JSON (the entry's `serde_json::to_vec` of `#[derive(Serialize)]` structs);
  aegon spent 5.69 µs, 2.38 µs of it JSON (glaze, a C++ library that writes from compile-time
  reflection).
- **akio's HTTP/2 was cheaper**: about 8% of samples, against aegon's nghttp2.

The cost in `serde_json` is generic: each field name is escaped and copied at run time through the
`Serializer` state machine, strings are scanned a byte at a time for characters to escape, and
integers go through `itoa` behind several layers of calls. HttpArena allows tuned entries to use
another JSON library or framework-specific code as long as the body is serialized per request
from live data.

## Decision

`akio_http::json`, a module that writes JSON into a `Vec<u8>`, with no dependencies and no
`unsafe` (akio-http keeps `#![forbid(unsafe_code)]`).

1. **`ToJson`**, implemented for strings, `bool`, the integers, `f32`/`f64`, `()`, `Option`,
   references, `Box`, slices, arrays and `Vec`. `json::to_vec(&value)` and
   `Context::json(status, &value)` (an `application/json` response) write a value.
2. **`json::object` and `json::array`** take a closure and put in the braces and commas:
   `Object::field(key, &value)`, `field_with(key, |out| ...)` for a nested value written in place,
   `entry(name, &value)` for a run-time name (escaped); `Array::push` and `push_with`.
3. **Field names are prepared at compile time.** `json_key!("name")` makes a `&'static Key`
   holding `"name":` built by `concat!`, checked in a `const` (a name that would need escaping does
   not compile), so writing a field name is one copy of a length the compiler knows.
   `Key::new` takes any `&'static str` and writes the name in pieces.
4. **`json_object!(Type { field, other = "name", ... })`** writes the `ToJson` impl of a struct,
   field by field, with prepared names.
5. **Strings are checked 8 bytes at a time** (SWAR on a `u64`: bytes below `0x20`, `"` and `\`).
   A string with nothing to escape is copied whole. Only what JSON requires is escaped, with the
   short forms where they exist and `\u00XX` otherwise; UTF-8 is copied unchanged.
6. **Integers are written four digits at a time**, then two, from a 200-byte table. Floats use the
   standard library's shortest round-trip form; NaN and the infinities are `null`.
7. **The small functions are `#[inline(always)]`.** Without it the field-name and string copies
   became `memmove` calls; with it they compile to fixed-size moves.

There is no reader: request bodies stay with whatever the application uses (`serde_json` in the
HttpArena entry, for the dataset). A fuzz target (`json_write`) checks that what is written decodes
back to the input, that integers match `std`, and that the SWAR test agrees with the byte-wise one.

The HttpArena entry writes the response straight from the dataset with `json::object` /
`json::array` / `json_key!`, in place of building `Processed` structs and calling
`serde_json::to_vec`. Its output is byte-for-byte the same: every `json` URI was compared, plain,
`h2c` and gzip, before the A/B. The entry is
`bench/results/httparena-2026-12-01/tools/akio-entry-main-adr221.rs`.

## Results

Microbenchmark of the entry's response over the seven `json-h2c` requests (1 to 50 items), mean
per request, one thread on gpu51: `serde_json` 4.83 µs, `sonic-rs` about 4.5 µs, this module
1.98 µs, a writer hand-written for this response (byte literals and `itoa`) 1.85 µs.

HttpArena on gpu51, same-run A/B: `main` (`63e80bac`, the entry with `serde_json`) against this
change (the entry with `akio_http::json`), event loops on io_uring and work stealing; best of 3 runs
per profile, 3 rounds in rotated order, one `quiet.sh` window. Ratios are the median of the
per-round ratios. Full numbers are in BENCHMARKS, "JSON writer".

- `json-h2c`: **1.70×** at 1,024 connections and **1.68×** at 4,096 (event loops), 1.68× and
  1.67× (work stealing); about 1.98M req/s against aegon's 1.37M in the 2026-12-01 run. p99 fell
  by 40–45%.
- `json-comp` (HTTP/1.1, gzip): **1.21×** and 1.20× (event loops), 1.20× and 1.19× (work
  stealing). Compression is now most of the rest.
- `json-tls`: 1.002× (event loops), 1.012× (work stealing). The load generator caps this profile;
  the server's CPU fell from 589% to 495% (event loops) and 694% to 658% (work stealing) at the
  same rate.

## Alternatives

- **Keep `serde_json`.** Correct and general, and the gap to aegon stays: it is the serializer, not
  the protocol.
- **`sonic-rs`.** SIMD helps parsing; for writing it measured about 4.5 µs, close to `serde_json`,
  and it brings `unsafe` and platform code.
- **A `serde::Serializer` of our own.** Keeps `#[derive(Serialize)]`, but field names still arrive
  as run-time `&str` through the `Serializer` calls, which is the cost being removed, and it makes
  akio-http depend on serde.
- **Hand-written code only in the entry.** Fast, but every application writing JSON responses would
  have to do the same; the module makes the fast path the ordinary one (`json_object!` and
  `Context::json`), and tests and fuzzes it once.
