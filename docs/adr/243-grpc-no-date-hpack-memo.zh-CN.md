# ADR-243：gRPC 响应不带 `date`；重复的 HPACK 字面值比较而不再解码

[English](243-grpc-no-date-hpack-memo.md) | 简体中文

状态：已采纳（2026-12-04）。涉及 akio-grpc、akio-http（`Response`、`Context`、`Detached`、HPACK 解码器）、
akio-h3。目标是缩小 HttpArena 上 WebSocket 和 gRPC 与 aegon 的差距（2026-12-03 在 `788dd4de` 上的重跑）。

## 背景

2026-12-03 的 HttpArena 重跑（3 轮取中位数）中，aegon 在三组测试上领先 akio：

| 测试 | aegon | akio-tuned（事件循环，io_uring） | akio-evloop（epoll） | akio（work stealing，epoll） |
|---|---:|---:|---:|---:|
| `echo-ws` 512c / 4096c | 1.52M / 1.48M | 1.48M / 1.44M | 1.32M / 1.29M | 1.25M / 1.22M |
| `echo-ws-pipeline` 512c | 21.58M | 20.59M | 18.90M | 18.07M |
| `unary-grpc` 256c / 1024c | 3.28M / 3.14M | 3.18–3.19M / 3.05–3.09M（三个条目） | | |

在 gpu51 上做了剖析（负载期间对服务端的 8 个 CPU 做 4 秒 `perf stat` 和 `perf record`，镜像与重跑相同，
akio 为 `main` `1a97f4da`）。

**gRPC。** 瓶颈不在服务端：akio 和 aegon 都只用了 8 个 CPU 中的 6.1–6.4 个，速率由 h2load（在另外 8 个
CPU 上）决定。客户端对每个响应要处理的字节数（含帧头，每个响应 38.0 对 37.0 字节）和帧数（HEADERS、DATA、
结尾的 HEADERS）相同，但 h2load 报告 akio 每个响应的头部块是 4 字节、aegon 是 3 字节，解码后约 83 和 50
字节：akio 发了 `date`，aegon 没有。ADR-238 在 HTTP/3 上已经发现，每个响应多一个字段，客户端（nghttp2 的
解码和 h2load 的 `on_header`）的工作就多几个百分点。

在服务端，`unary-grpc` 中 akio 90% 的周期在用户态（4 秒内用户态 118G、内核 13G 个周期，每个调用约 9.3K
个用户态周期）。其中 `decode_huffman` 一项就占 5.8%：h2load 和 curl 使用的 nghttp2 从不索引 `:path`（以及
`content-length`），所以每个请求都把 `/benchmark.BenchmarkService/GetSum` 作为同样的 Huffman 编码字面值
发送，akio 每次都重新解码。其余开销较分散：`headers_complete` 中的 HPACK 解码和请求构建 10.4%，
`write_headers` 中的响应头 8.4%，`Headers::get` 5.7%，路由 3.6%。

**WebSocket，io_uring（akio-tuned）。** 两个服务端都用满了 8 个 CPU，所以每条消息的开销就决定了速率。
在 `echo-ws-pipeline` 512c（每次读 16 条消息）下，每条消息的内核周期数相同（两者都约 1,600），akio 的
用户态每条消息约 266 个周期，aegon 为 218。akio 的用户态时间花在帧解码和逐条发送上（`WsSession::on_data`
及其闭包占全部周期的 4.6%，`WsSender::send_data` 2.3%），UTF-8 校验 1.0%，去掩码 1.3%，还有 0.5% 在
vDSO：为了慢回调报告，每个回调都会计时（每次读一次时钟）。没有哪一项可以单独去掉：RFC 6455 要求 UTF-8
校验；akio-ws 是 `forbid(unsafe_code)`，与去掩码合并的校验无法交出 `&str`；去掩码的各种写法 ADR-207 已经
测过；时钟读数供 `akio_loop_callback_seconds_total` 使用。

**WebSocket，epoll（akio、akio-evloop）。** ADR-217 的结论仍然成立：epoll 上每次读要一次 `recvfrom` 和
一次 `sendto`（`echo-ws-pipeline` 下 3 秒 5.98M 次系统调用，io_uring 为 120K），内核占 85–94% 的周期；
epoll 与 io_uring 之间 10% 的差距来自系统调用次数，只有经由 ring 批量提交才能消除。

## 决定

1. **akio-grpc 的响应默认不带 `date`**（`GrpcServer::date_header(bool)`，默认 `false`）。gRPC 的线上格式
   （[PROTOCOL-HTTP2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)）规定的响应头是
   `:status`、`content-type`、编码相关字段和自定义元数据；grpc-go、grpc-java 和 gRPC C-core 都不发
   `date`。设为 `true` 时每个响应都带上。处理函数用 `Sink::set_header` 设置的 `date` 仍会发送。
2. **akio-http 新增 `Response::set_date_header(bool)` / `date_header()`**：一个响应可以声明不要自动添加的
   `date`，HTTP/1、HTTP/2 和 HTTP/3 都遵守（`H3Config::date_header` 仍可对整个 HTTP/3 服务端关掉它）。流式
   响应头通过 **`Context::stream_head(Response)` / `Detached::stream_head(Response)`** 传入，即以
   `Response` 作为响应头的 `stream_response`；`stream_response` 现在调用它。默认值不变：其他响应仍带 `date`。
3. **HPACK 解码器保留最近一个"不索引"字段的 Huffman 编码值**（编码后 8 到 256 字节），连同解码结果和字段
   类别。下一个这类值的编码字节相同时，只做比较，不再解码。"永不索引"（敏感）字段不保留。缓冲区复用，
   每个连接只分配一次（最多 256 字节编码、409 字节解码结果）。

没有做的：
- WebSocket 路径没有改动（见背景）。每个回调读一次时钟可以改成每批完成事件读一次，但那样
  `akio_loop_callback_seconds_total` 和逐回调的慢回调报告衡量的就是批次而不是回调了。
- 其他地方的 `date` 仍默认开启（ADR-238 对 HTTP 的决定）。

### 用户不在时做出的决定及用户的复核

- **用户已确认（2026-12-04）：默认保持不带**，按照 gRPC 官方实现（grpc-go、grpc-java 和 gRPC C-core 都不发
  `date`）。需要严格遵循 RFC 9110 第 6.6.1 节（有时钟的源服务器发送 `Date`）的应用可以设置
  `date_header(true)`。当时提交复核的内容：
- gRPC 响应默认不带 `date`。这与 ADR-238 不同：在那里用户为 HTTP/3 选择了默认带 `date`、提供关闭选项。
  把 gRPC 区别对待的理由：gRPC 协议中没有 `date`，参考实现都不发，客户端也从不读取；添加 `date` 的 HTTP
  库（hyper，因而 tonic）是作为 HTTP 服务器这样做的。如果用户希望这里也沿用 ADR-238 的规则，默认值改成
  `true` 只需一行，HttpArena 的条目届时需要加 `.date_header(false)` 才能保住这部分收益。

## 影响

在 gpu51 上同轮 A/B（`quiet.sh`，3 轮，轮换顺序；事件循环 + io_uring，与 akio-tuned 条目的设置相同）。

`date`（`ab1`；同一镜像加实验开关，只有这个字段不同）：

| 测试，连接数 | 带 `date` | 不带 | 比值（中位数，各轮） | aegon |
|---|---:|---:|---:|---:|
| `unary-grpc` 256 | 3,170,000 | 3,256,000 | 1.027（1.023–1.029） | 3,278,000 |
| `unary-grpc` 1024 | 3,051,000 | 3,137,000 | 1.028（1.024–1.029） | 3,139,000 |
| `unary-grpc-tls` 256 | 3,086,000 | 3,169,000 | 1.027（1.023–1.029） | 3,122,000 |
| `unary-grpc-tls` 1024 | 2,903,000 | 2,983,000 | 1.028（1.026–1.028） | 2,910,000 |

不带 `date` 时，akio 在 `unary-grpc` 上与 aegon 持平（0.993 / 0.999），在 `unary-grpc-tls` 上领先
（1.015 / 1.025）。

整个改动（`ab3`：`main`（即 `ab1` 中关掉开关的镜像）对比本改动；gRPC 去掉 `date`，所有 HTTP/2 连接都有
记忆）：

| 测试，连接数 | 之前：请求/秒（CPU） | 之后：请求/秒（CPU） | 请求/秒比值（中位数，各轮） | 每请求 CPU |
|---|---:|---:|---:|---:|
| `unary-grpc` 256 | 3,174,000（628%） | 3,251,000（564%） | 1.025（1.022–1.027） | −12% |
| `unary-grpc` 1024 | 3,051,000（649%） | 3,141,000（571%） | 1.030（1.025–1.032） | −15% |
| `baseline-h2` 256 | 6,616,000（647%） | 6,601,000（561%） | 0.997（0.996–0.998） | −13% |
| `baseline-h2` 1024 | 6,373,000（629%） | 6,380,000（570%） | 1.001（1.001–1.001） | −10% |
| `baseline-h2c` 256 | 6,964,000（723%） | 6,965,000（578%） | 1.001（0.998–1.004） | −20% |
| `baseline-h2c` 1024 | 6,798,000（671%） | 6,814,000（572%） | 1.002（1.002–1.004） | −15% |
| `baseline-h2c` 4096 | 6,193,000（616%） | 6,198,000（528%） | 0.999（0.990–1.005） | −14% |
| `json-h2c` 1024 | 1,986,000（809%） | 1,987,000（807%） | 1.000（0.999–1.002） | 0% |
| `json-h2c` 4096 | 1,923,000（818%） | 1,926,000（776%） | 1.002（0.997–1.003） | −5% |

这些 HTTP/2 测试的瓶颈是 h2load，所以记忆的效果体现在服务端 CPU（docker 的测量，3 轮中位数）上，而不是
请求数上。`baseline-h2` 和 `baseline-h2c` 重复同一个路径；`json-h2c` 在许多路径间轮换，每次都不命中，测的是
记忆帮不上忙时的开销：持平，两边服务端的 8 个 CPU 都已用满。

- epoll 条目（`akio`、`akio-evloop`）没有单独测量：重跑中它们的 `unary-grpc` 速率与 akio-tuned 相同
  （256c 下 3.18–3.19M），由 h2load 决定，而且两项改动都在后端之上。
- WebSocket 的差距仍在：akio-tuned 为 aegon 的 0.95–0.97，epoll 条目再低约 10%（见背景）。
- 从响应里读取 `date` 的 gRPC 客户端将读不到它，除非服务端设置 `date_header(true)`；没有哪个 gRPC 库读它。
- 新 API：`Response::set_date_header`、`Response::date_header`、`Context::stream_head`、
  `Detached::stream_head`、`GrpcServer::date_header`。`Response` 增加的 `bool` 落在原有的填充里（大小仍为
  168 字节）。
- HPACK 解码器每个连接多一个 `Memo`（两个 `Vec` 和一个字节，56 字节），其缓冲区在第一次遇到值得保留的
  编码字面值时分配。
