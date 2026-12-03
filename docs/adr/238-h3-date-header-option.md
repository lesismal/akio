# ADR-238: An option to leave the automatic `date` out of HTTP/3 responses

English | [简体中文](238-h3-date-header-option.zh-CN.md)

Status: accepted (2026-12-04). Adds an option to the HTTP/3 server (ADR-102); the default is
unchanged.

## Context

An akio HTTP/3 server adds a `date` field to every response that has none, from a value cached
per second. RFC 9110 section 6.6.1 asks an origin server with a clock to send one.

After ADR-235, HttpArena's `baseline-h3` still trailed fib by 2.9% on gpu51. The response heads
differ by one field: akio sends `:status`, `content-type`, `date` and `content-length`, and fib's
HTTP/2 and HTTP/3 responses carry no `date`. h2load-h3 is the bottleneck in that test (711-719%
of its 8 CPUs against every server), and most of its time goes to work per header field in
nghttp3 and h2load: decoding, checking, copying, and h2load's `on_header`. One field more per
response is about 5% more client work. Bytes and packets are not the cause: akio sends fewer
bytes per request than fib in both directions.

A same-run A/B with experimental switches (3 rounds in turned order) isolated each part of the
head:

| `baseline-h3` | req/s | against akio as is |
|---|---:|---:|
| akio as is | 2,030,600 | |
| `date` as a literal instead of a dynamic reference | 2,009,641 | 0.990× |
| `content-type` matching static entry 54 | 2,049,604 | 1.009× |
| no `date` | 2,135,490 | 1.052× |
| no `date`, `content-type` static | 2,164,396 | 1.066× |
| fib | 2,090,643 | 1.030× |

`static-h3` was level for every variant (400k-406k).

The cost is in the field itself. A literal `date` is slower than the dynamic reference, so the
client's Section Acknowledgments for that reference are not what costs.

Other libraries send Date by default and let the application turn it off:
- fasthttp has `Server.NoDefaultDate`, and fiber v3 has `Config.DisableDefaultDate`;
- hyper 1.x has `auto_date_header(false)` for HTTP/1 and HTTP/2;
- Go's net/http drops it when the handler sets `Header()["Date"] = nil`;
- quic-go's http3 always adds it, unless the handler sets one;
- quiche adds no fields of its own.

No HttpArena entry turns Date off.

## Decision

`H3Config::date_header`, default `true`. With `false`, the server adds no `date`; a `date` the
service sets is still sent. This is the user's decision: send Date by default, as the libraries
above do, and give an option to leave it out. fib gets the same treatment in its own repository.

The default stays RFC-conforming. Turning it off is the application's call, for example when a
proxy in front adds `Date`, or a benchmark wants the smallest head. akio's HttpArena entry keeps
the default.

## Consequences

- Same-run A/B on gpu51 (3 rounds in turned order, one image with the option read from the
  environment; BENCHMARKS, "HTTP/3 date option"): `baseline-h3` 2,038,905 req/s with `date`,
  2,137,906 without (1.049×; fib 2,090,294). `static-h3` 402,651 and 404,700 (1.005×; fib
  400,212). Server CPU per request is 6% lower without it.
- Nothing changes for existing users: the default keeps `date`, and the check per response is a
  `bool` already in the connection's sink.
- The option is for HTTP/3 only. akio-http's HTTP/1 and HTTP/2 always add `date`.

## Alternatives

- **No `date` by default, as fib's HTTP/2 and HTTP/3 do**: fastest, but it drops a field RFC 9110
  asks for. Not taken; the user chose a default-on option.
- **`content-type` written to match static entry 54** (`text/plain;charset=utf-8`, no space):
  +0.9%. It is a change to the value a handler wrote, and is separate from this ADR.
- **`date` as a literal, so that no section needs an acknowledgment**: −1.0%, slower.
