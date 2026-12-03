# ADR-239: akio-webdav streams a large PROPFIND multistatus

English | [简体中文](239-webdav-streamed-multistatus.zh-CN.md)

Status: accepted (2026-12-04). akio-webdav; akit's WebDAV benchmark (akit
`bench/results/webdav-2026-12-03`).

## Context

akit's benchmark of its `webdav` handler against fit put akit's peak RSS at 595 MB against fit's
269 MB. Running akit alone and reading `VmHWM` after each case showed where the memory went:
`PROPFIND` `Depth: 1` on a collection of 10,000 files, 8 at a time, took the process from 175 MB to
570 MB, and the memory was not given back.

`Inner::propfind` built the whole multistatus in one `String` (6.9 MB for those 10,000 files, in
allprop), grown by doubling, and answered it with its length. Each request held that, its
reallocations and the response's copy on the way out; and glibc, which serves allocations that
size from a thread's arena once its mmap threshold has risen past them, kept the freed memory
in the arenas of the pool threads that built them. Go's `x/net/webdav`, under fit, writes the
multistatus to the response as it goes.

## Decision

Past 256 resources (`STREAM_MIN`), a `PROPFIND` answered through the server (`Service`) is
streamed. `Inner::answer` returns `Answer::List` for it, with the walk's resources (path and
metadata), instead of a `Response`; the request's file system work up to the walk is unchanged.
The dispatcher starts a streamed response (`Detached::stream_response`, 207,
`application/xml; charset=utf-8`; chunked on HTTP/1.1 kept alive, up to the close otherwise) and
writes the multistatus in pieces of about 64 KiB from the pool:

- Each piece reads its resources' properties (dead properties, locks, ACLs) under the request's
  regions, taken for that piece alone, so a slow client never holds a writer back.
- Past 256 KiB queued for the client, the writer stops and leaves the pool; the stream's
  `on_drain` resumes it on the request's pool (the server's `pool`, or the engine's logical
  pool, `resume`). A slow client holds neither a worker nor more than about 320 KiB of answer.
- A client gone mid-answer fails the next write: the stream is dropped, and the request ends
  `End::Gone`.
- `max_propfind_responses` still bounds the walk; its 507 for the request's URL ends the stream.

Up to 256 resources the multistatus is built whole and answered with its length, as before.
`WebDav::handle` (in process, no streaming) builds every multistatus whole, with the same
writer, so the bytes are the same either way.

## Consequences

- A request's memory for a `PROPFIND` is its resources' list (about 100 bytes a resource) and a
  piece, not the multistatus; the multistatus's allocations are small enough to come from mmap
  or be reused.
- A large multistatus has no `Content-Length`. Clients read chunked bodies (litmus, rclone,
  cadaver, Finder, Explorer all do); fit's answer, from Go, is chunked too.
- The properties of a large answer are read piece by piece, not under one hold of the regions:
  a `PROPPATCH` or `LOCK` that lands while it is written can show in the later pieces. The
  resources and their metadata are still those of one walk. Go's `x/net/webdav` holds nothing
  while it writes.

## Measured

gpu51, akit's `webdav` handler (akit `c2da38cf`) on akio `78d9e2fc` and on this change, epoll,
server on CPUs 0-7 and akit's Go load generator on 8-15, allprop `PROPFIND` `Depth: 1`, 2 s
warm-up, 8 s measured, two rounds in turn under the exclusive bench lock (within 1% of each other in
requests a second and 25 MB; round 1 here). `VmHWM` and `VmRSS` after each case, one process through the three:

| case | before ops/s | after ops/s | before p99 ms | after p99 ms | before peak / RSS MB | after peak / RSS MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 files, 16 at a time | 1,547 | 1,491 | 19.3 | 20.1 | 55 / 55 | 29 / 28 |
| 10,000 files, 8 at a time | 144 | 146 | 70.2 | 81.2 | 313 / 219 | 79 / 74 |
| 10,000 files, 64 at a time | 151 | 152 | 532 | 512 | 495 / 419 | 116 / 98 |

The peak is a quarter of what it was, and what stays after it a quarter too; throughput is level
at 10,000 files (about 1 GB/s of XML either way) and 3.7% lower at 1,000, where the pieces cost
more writes per byte; p99 at 10,000 files and 8 clients is 11-17 ms higher (the first bytes leave
earlier, the last a little later).
