# ADR-238：HTTP/3 响应可以不自动加 `date` 的选项

[English](238-h3-date-header-option.md) | 简体中文

状态：已采纳（2026-12-04）。给 HTTP/3 服务端（ADR-102）加一个选项，默认行为不变。

## 背景

akio 的 HTTP/3 服务端给每个没有 `date` 的响应加上这个字段，值每秒缓存一次。RFC 9110 第 6.6.1 节要求有
时钟的源服务器发送它。

ADR-235 之后，HttpArena 的 `baseline-h3` 在 gpu51 上仍比 fib 低 2.9%。两者的响应头差一个字段：akio 发
`:status`、`content-type`、`date`、`content-length`，fib 的 HTTP/2 和 HTTP/3 响应不带 `date`。这个测试
的瓶颈是 h2load-h3（对每个服务端都用到其 8 个 CPU 的 711–719%），它的时间大多花在 nghttp3 和 h2load 中
逐个头字段的处理上：解码、校验、拷贝，以及 h2load 的 `on_header`。每个响应多一个字段，客户端的工作约多
5%。字节和包数不是原因：akio 每个请求在两个方向上的字节都比 fib 少。

用实验开关做的同轮 A/B（3 轮，轮换顺序）把响应头的各部分分开测量：

| `baseline-h3` | 请求/秒 | 相对 akio 现状 |
|---|---:|---:|
| akio 现状 | 2,030,600 | |
| `date` 用字面值而非动态引用 | 2,009,641 | 0.990× |
| `content-type` 对上静态表第 54 项 | 2,049,604 | 1.009× |
| 不发 `date` | 2,135,490 | 1.052× |
| 不发 `date`，`content-type` 用静态表 | 2,164,396 | 1.066× |
| fib | 2,090,643 | 1.030× |

`static-h3` 上各变体持平（400k–406k）。

代价在字段本身。字面值的 `date` 比动态引用更慢，所以客户端为这个引用发的 Section Acknowledgment 不是
代价所在。

其他库默认发送 Date，并让应用关掉：
- fasthttp 有 `Server.NoDefaultDate`，fiber v3 有 `Config.DisableDefaultDate`；
- hyper 1.x 在 HTTP/1 和 HTTP/2 上有 `auto_date_header(false)`；
- Go 的 net/http 在处理函数设置 `Header()["Date"] = nil` 时不发；
- quic-go 的 http3 总是加上，除非处理函数自己设置了；
- quiche 不自己加任何字段。

HttpArena 上没有条目关掉 Date。

## 决定

`H3Config::date_header`，默认 `true`。设为 `false` 时服务端不加 `date`；服务自己设置的 `date` 照常发送。
这是用户的决定：像上面这些库一样默认发送 Date，并提供不发的选项。fib 在它自己的仓库中做同样的改动。

默认行为仍符合 RFC。关掉与否由应用决定，例如前面有代理会加 `Date`，或者基准测试想要最小的响应头。akio 的
HttpArena 条目保持默认。

## 影响

- gpu51 上的同轮 A/B（3 轮，轮换顺序，同一个镜像，选项从环境变量读取；BENCHMARKS“HTTP/3 date 选项”）：
  `baseline-h3` 带 `date` 2,038,905 请求/秒，不带 2,137,906（1.049×；fib 2,090,294）。`static-h3`
  402,651 与 404,700（1.005×；fib 400,212）。不带时服务端每个请求的 CPU 少 6%。
- 现有用户没有变化：默认保留 `date`，每个响应的检查只是连接 sink 里已有的一个 `bool`。
- 这个选项只用于 HTTP/3。akio-http 的 HTTP/1 和 HTTP/2 总是加 `date`。

## 备选方案

- **像 fib 的 HTTP/2 和 HTTP/3 那样默认不发 `date`**：最快，但丢掉了 RFC 9110 要求的字段。未采用；用户
  选择了默认开启的选项。
- **把 `content-type` 写成对上静态表第 54 项**（`text/plain;charset=utf-8`，无空格）：+0.9%。这会改变
  处理函数写的值，与本 ADR 无关，另行考虑。
- **`date` 用字面值，让任何段都不需要确认**：−1.0%，更慢。
