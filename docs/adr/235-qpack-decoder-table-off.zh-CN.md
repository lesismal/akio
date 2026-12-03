# ADR-235：默认不给对端编码器 QPACK 动态表

[English](235-qpack-decoder-table-off.md) | 简体中文

状态：已采纳（2026-12-03）。修改 QPACK 工作（ADR-102）中的一个默认值。

## 背景

`H3Config::qpack_max_table_capacity` 与 `H3ClientOptions::qpack_max_table_capacity` 设定本端解码器通告的
`SETTINGS_QPACK_MAX_TABLE_CAPACITY`，也就是对端编码器可以填多大的动态表。两者默认都是 4096。会用这张表的
对端（h2load-h3 所用的 nghttp3、浏览器）因此会插入它重复发送的字段，在编码器流上发送插入指令，并在解码器
流上跟踪本端的确认。quiche 和 fib 默认通告 0。

HttpArena 的 `baseline-h3` 对比 fib 显示了这张表在客户端是瓶颈时的代价：对每个服务端，h2load 都用到其
8 个 CPU 的 711–719%。容量为 4096 时，h2load 的每个请求在线上约 49 字节；为 0 时约 86 字节。nghttp3 的
编码工作（查找、插入，以及阻塞流和确认的记账）花掉客户端的 CPU，比省下的 37 字节更贵。在服务端，这张表
让每个请求都多一份解码工作，每个连接多占 4 KiB。

## 决定

`qpack_max_table_capacity` 在服务端（`H3Config`）和客户端（`H3ClientOptions`）都默认为 0，对端编码器
因此只用静态表引用和字面值。这个设置仍会显式发送（`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`），也仍可配置；
想省请求字节的应用通常设为 4096。

这是用户的决定（“默认关掉，和 quiche、fib 一致”），做出时已知以下实测代价：

- 来自会用这张表的客户端，每个请求约多 37 字节（86 对 49）；
- `baseline-h3` 中服务端每个请求的 CPU 约多 5%；
- 每个连接少占 4 KiB 内存；
- 此前的 A/B 中 `baseline-h3` 吞吐约 +4%（合入前的同轮 A/B 中为 +2.7%）。

不变的部分：

- 本端自己的编码器（`qpack_encoder_capacity`：服务端 4096，客户端 0）仍使用对端允许的表。所以 akio 服务端
  回复浏览器或 h2load 时，`date`、`content-type`、`server` 仍是一字节的引用。
- `qpack_blocked_streams` 仍为 16；只有设置了大于 0 的容量后它才起作用。

## 影响

- gpu51 上与 main 的同轮 A/B（fib 同时测量，3 轮，轮换顺序；BENCHMARKS“HTTP/3 对比 fib”）：`baseline-h3`
  1,982,646 → 2,036,528 请求/秒（+2.7%；fib 2,090,307），`static-h3` 396,698 → 400,343（+0.9%；fib 400,061）。
  服务端每个请求的 CPU +4.7%。
- `quic-bench h3`（akio 客户端与服务端，64 个在途请求）：704,313 → 840,801 请求/秒（+19%）。客户端编码器
  本来就关闭，所以差别在服务端编码器：它不再往客户端的表里插入，也不再跟踪其确认。
- 来自会用这张表的客户端的请求，在线上大约多 37 字节。
- akio 客户端现在也通告 0，所以 akio 到 akio 的响应会以字面值带上 `date` 等重复字段，除非客户端调高容量。
- 除非配置，连接不再持有解码表，省下 4 KiB。
- 用到动态表的测试（`frames`、`features`、`stream_response`）和 `h3-interop` 的 `qpack` 模式自行把容量设为
  4096。

## 备选方案

- **把本端编码器也关掉**：在 `baseline-h3` 中比这个改动差（+0.6%，单关解码器一侧约 +4%）。那样每个响应都
  要以字面值重复 `date`、`content-type`、`server`，响应头字节约为三倍，客户端还要全部解密并解析。
- **一个接收批次的回复在批次结束时一起发出**，让回复像 fib 那样装满整个包：`baseline-h3` +0.8%（与本改动
  一起 +4.4%），但 `quic-bench h3` 少 25%。即使只对服务端连接这样做也一样，因为服务端的回复要等它的批次
  结束，流水线变成步调一致的往返。未采用。
