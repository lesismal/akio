# ADR-243: gRPC responses without `date`; repeated HPACK literals compared, not decoded

English | [简体中文](243-grpc-no-date-hpack-memo.zh-CN.md)

Status: accepted (2026-12-04). akio-grpc, akio-http (`Response`, `Context`, `Detached`, HPACK
decoder), akio-h3. Closing the HttpArena WebSocket and gRPC gaps to aegon (2026-12-03 rerun at
`788dd4de`).

## Context

In the 2026-12-03 HttpArena rerun (median of 3), aegon led akio on three groups of profiles:

| Profile | aegon | akio-tuned (event loops, io_uring) | akio-evloop (epoll) | akio (work stealing, epoll) |
|---|---:|---:|---:|---:|
| `echo-ws` 512c / 4096c | 1.52M / 1.48M | 1.48M / 1.44M | 1.32M / 1.29M | 1.25M / 1.22M |
| `echo-ws-pipeline` 512c | 21.58M | 20.59M | 18.90M | 18.07M |
| `unary-grpc` 256c / 1024c | 3.28M / 3.14M | 3.18–3.19M / 3.05–3.09M (all three) | | |

Profiled on gpu51 (`perf stat` and `perf record` on the server's 8 CPUs over 4 s of load, same
images as the rerun, `main` `1a97f4da` for akio).

**gRPC.** The server is not the limit: akio and aegon both use 6.1–6.4 of their 8 CPUs, and h2load
(on the other 8 CPUs) decides the rate. What the client has to do per response is the same in
bytes (38.0 against 37.0 bytes per response, both counting frame headers) and frames (HEADERS,
DATA, trailing HEADERS), but h2load reports 4 bytes of header blocks per response for akio and 3
for aegon, decoding to about 83 and 50 bytes: akio sends a `date`, aegon does not. As ADR-238 found
for HTTP/3, a field more per response is several percent more work in the client (nghttp2's
decoding and h2load's `on_header`).

On the server, user space takes 90% of akio's cycles in `unary-grpc` (118G user against 13G
kernel cycles in 4 s, about 9.3K user cycles per call). `decode_huffman` alone is 5.8%: nghttp2,
which h2load and curl use, never indexes `:path` (nor `content-length`), so every request sends
`/benchmark.BenchmarkService/GetSum` as the same Huffman-coded literal, and akio decoded it every
time. The rest is spread: HPACK decoding and request building in `headers_complete` 10.4%,
response heads in `write_headers` 8.4%, `Headers::get` 5.7%, the router 3.6%.

**WebSocket, io_uring (akio-tuned).** Both servers use all 8 CPUs, so the cost per message is the
rate. At `echo-ws-pipeline` 512c (16 messages per read), the kernel's cycles per message are the
same (about 1,600 for both), and akio spends about 266 user cycles per message against aegon's
218. akio's user time is the frame decoder and the per-message send (`WsSession::on_data` and its
closures 4.6%, `WsSender::send_data` 2.3% of all cycles), the UTF-8 check (1.0%) and unmasking
(1.3%), and 0.5% in the vDSO: each callback is timed for the slow-callback report (one clock read
per read). There is no single cost to remove: RFC 6455 requires the UTF-8 check, akio-ws is
`forbid(unsafe_code)` so a check fused into unmasking cannot hand out a `&str`, ADR-207 measured
the unmask variants, and the clock read feeds `akio_loop_callback_seconds_total`.

**WebSocket, epoll (akio, akio-evloop).** ADR-217's finding holds: on epoll each read costs a
`recvfrom` and a `sendto` (5.98M system calls in 3 s at `echo-ws-pipeline` against 120K on
io_uring) and the kernel takes 85–94% of the cycles; the 10% between epoll and io_uring is the
syscall count, which only batching through a ring removes.

## Decision

1. **akio-grpc leaves `date` out of its responses by default**
   (`GrpcServer::date_header(bool)`, default `false`). gRPC's wire format
   ([PROTOCOL-HTTP2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)) defines the
   response headers as `:status`, `content-type`, the encodings and custom metadata, and grpc-go,
   grpc-java and gRPC C-core send no `date`. `true` gives every response one. A `date` the handler
   sets with `Sink::set_header` is still sent.
2. **`Response::set_date_header(bool)` / `date_header()`** in akio-http: a response that should go
   without the automatic `date` says so, on HTTP/1, HTTP/2 and HTTP/3 (`H3Config::date_header`
   still turns it off for a whole HTTP/3 server). Streamed heads get it through
   **`Context::stream_head(Response)` / `Detached::stream_head(Response)`**, `stream_response` with
   the head as a `Response`; `stream_response` now calls it. Defaults are unchanged: every other
   response keeps its `date`.
3. **The HPACK decoder keeps the last Huffman-coded value of a field sent without indexing**
   (8 to 256 coded bytes), with its decoded bytes and field class. When the next such value has
   the same coded bytes, it is compared, not decoded. Never-indexed (sensitive) fields are not
   kept. The buffers are reused, so a connection allocates them once (at most 256 coded and 409
   decoded bytes).

Not done:
- Nothing changes in the WebSocket path (see Context). The clock read per callback could become a
  read per batch of completions, but `akio_loop_callback_seconds_total` and the per-callback slow
  report would then measure batches, not callbacks.
- `date` stays on by default everywhere else (ADR-238's decision for HTTP).

### Decisions taken while the user was away, and the user's review

- **Confirmed by the user (2026-12-04): the default stays off**, following the official gRPC
  implementations (grpc-go, grpc-java and gRPC C-core send no `date`). `date_header(true)` is
  there for an application that wants RFC 9110 section 6.6.1 strictly (an origin server with a
  clock sends `Date`). What was proposed for review:
- gRPC responses without `date` by default. This differs from ADR-238, where the user chose
  `date` on by default for HTTP/3 with an option to turn it off. The reasons for treating gRPC
  apart: the gRPC protocol has no `date`, the reference implementations send none, and clients
  never read it; HTTP libraries that add one (hyper, so tonic) do it as HTTP servers. If the user
  prefers ADR-238's rule here too, the default flips to `true` in one line and the HttpArena
  entry would then need `.date_header(false)` to keep the gain.

## Consequences

Same-run A/Bs on gpu51 (`quiet.sh`, 3 rounds, order rotated; event loops on io_uring, the
akio-tuned entry's setup).

`date` (`ab1`; one image with an experiment switch, so only the field differs):

| Profile, connections | with `date` | without | ratio (median, per round) | aegon |
|---|---:|---:|---:|---:|
| `unary-grpc` 256 | 3,170,000 | 3,256,000 | 1.027 (1.023–1.029) | 3,278,000 |
| `unary-grpc` 1024 | 3,051,000 | 3,137,000 | 1.028 (1.024–1.029) | 3,139,000 |
| `unary-grpc-tls` 256 | 3,086,000 | 3,169,000 | 1.027 (1.023–1.029) | 3,122,000 |
| `unary-grpc-tls` 1024 | 2,903,000 | 2,983,000 | 1.028 (1.026–1.028) | 2,910,000 |

Without `date` akio is level with aegon on `unary-grpc` (0.993 / 0.999) and ahead on
`unary-grpc-tls` (1.015 / 1.025).

The whole change (`ab3`: `main`, i.e. `ab1`'s image with the switch off, against this change; gRPC
loses its `date` and every HTTP/2 connection gets the memo):

| Profile, connections | before: req/s (CPU) | after: req/s (CPU) | req/s ratio (median, per round) | CPU per request |
|---|---:|---:|---:|---:|
| `unary-grpc` 256 | 3,174,000 (628%) | 3,251,000 (564%) | 1.025 (1.022–1.027) | −12% |
| `unary-grpc` 1024 | 3,051,000 (649%) | 3,141,000 (571%) | 1.030 (1.025–1.032) | −15% |
| `baseline-h2` 256 | 6,616,000 (647%) | 6,601,000 (561%) | 0.997 (0.996–0.998) | −13% |
| `baseline-h2` 1024 | 6,373,000 (629%) | 6,380,000 (570%) | 1.001 (1.001–1.001) | −10% |
| `baseline-h2c` 256 | 6,964,000 (723%) | 6,965,000 (578%) | 1.001 (0.998–1.004) | −20% |
| `baseline-h2c` 1024 | 6,798,000 (671%) | 6,814,000 (572%) | 1.002 (1.002–1.004) | −15% |
| `baseline-h2c` 4096 | 6,193,000 (616%) | 6,198,000 (528%) | 0.999 (0.990–1.005) | −14% |
| `json-h2c` 1024 | 1,986,000 (809%) | 1,987,000 (807%) | 1.000 (0.999–1.002) | 0% |
| `json-h2c` 4096 | 1,923,000 (818%) | 1,926,000 (776%) | 1.002 (0.997–1.003) | −5% |

The HTTP/2 profiles are limited by h2load, so the memo shows as server CPU (docker's measure, the
median of 3), not requests. `baseline-h2` and `baseline-h2c` repeat one path; `json-h2c` rotates
over many, so it misses every time and measures the memo's cost when it does not help: level, with
the server's 8 CPUs saturated either way.

- The epoll entries (`akio`, `akio-evloop`) were not measured apart: their `unary-grpc` rate was
  the same as akio-tuned's in the rerun (3.18–3.19M at 256c), set by h2load, and both changes are
  above the backend.
- The WebSocket gaps stay: akio-tuned at 0.95–0.97 of aegon, the epoll entries about 10% below
  it (see Context).
- A gRPC client that reads `date` from responses no longer finds one unless the server sets
  `date_header(true)`; no gRPC library does.
- New API: `Response::set_date_header`, `Response::date_header`, `Context::stream_head`,
  `Detached::stream_head`, `GrpcServer::date_header`. `Response` gains a `bool` that fits its
  padding (168 bytes before and after).
- The HPACK decoder grows by one `Memo` (two `Vec`s and a byte, 56 bytes) per connection, its
  buffers allocated on the first coded literal worth keeping.
