# ADR-240：承载隧道的 HTTP/2 连接按 relay 处理，隧道按实际写出限速

[English](240-h2-tunnel-relayed.md) | 简体中文

状态：已采纳（2026-12-04）。akio-http 的 HTTP/2 服务端，akio-socks 在流上的 `CONNECT`；akit
decisions-pending 第 67 行。

## 背景

akio 的每个连接在发给对端的输出排队超过 `Config::write_high_watermark`（默认 256 KiB）时停止读。
relay 的连接不受此限（`ConnInner::set_relayed`，ADR-191）：它们的输出是另一侧的数据，而一个能写
才去读的对端会等我们，我们又在等它。akio-socks 把 TCP 隧道的两端都标为 relay，但承载 `CONNECT`
隧道（A134）的 HTTP/2 连接没有。

Go 的 net/http2 Transport 就是这样的对端：它的读循环在连接的写锁下发 WINDOW_UPDATE，而写方阻塞在
写操作里时一直持有这把锁。隧道的回显把代理的输出推过水位后，代理停止读；客户端的写方于是持锁阻塞，
读方等锁、不再读，代理的输出也就再也降不下去。akio 自己的测试客户端在给写方单独一个线程之前也
这样死锁过。

只把连接标为 relay，会把死锁换成无界队列：隧道按流的队列（`StreamWriter::queued_bytes`、
`on_drain`）给上游限速，而它只计尚未分帧的字节。客户端通常开的窗口很大（Go 的连接窗口是 1 GiB），
数据会立刻全部分帧，堆在连接的发送队列里，而这个队列此时没有任何约束。

## 决定

- **relay。** 一个流成为隧道（对 `CONNECT` 流式返回 `2xx`，或接受扩展 `CONNECT`）时，把它的连接
  标为 relay，直到连接结束。
- **按写出，不按分帧。** HTTP/2 上的 `StreamWriter::queued_bytes`（以及扩展 `CONNECT` 上
  WebSocket 发送端的）改为本流尚未分帧的字节加上连接的发送队列，与它文档一直写的含义（“已写入但
  还没上线”）一致。`on_drain` 在本流的字节都已分帧、且连接的队列降到其 `write_high_watermark`
  （`ConnInner::on_queued_below`）时运行，或在流或连接消失时运行。

连接的队列是共享的，一个流可能要等别的流的帧；但以前让整个连接停读的也正是这个队列的水位，所以
没有哪个生产者会比以前等得更久。akio-socks 无需改动：它本来就按 `queued_bytes` 和 `on_drain` 限速。

## 影响

- 测试：`h2_a_client_whose_reader_waits_on_its_writer_is_not_deadlocked`（akio-socks
  `connect_streams`）。客户端像 Go 那样在锁下写帧，读方的 WINDOW_UPDATE 也在内；socket 缓冲固定为
  64 KiB（回环口自己的缓冲会涨到几 MB，掩盖停顿）；读方晚 300 ms 开始；两条隧道各经回显上游传
  16 MiB。改动前，每次运行客户端的写都超时（代理停止了读）；改动后测试 0.7 s 通过（macOS 上 5 次
  全过，以及 gpu51 矩阵）。
- HTTP/2 上提供的文件（`FilePump`）现在也按连接的队列暂停：读得慢的客户端最多让服务端为一个文件
  排约 256 KiB，而不是它窗口那么多。
- 承载过隧道的连接一直保持 relay：其他流的响应也不再让它停读。这些响应受 HTTP/2 流控和
  `max_conn_pending_bytes` 约束，按 `queued_bytes` 或 `on_drain` 限速的生产者现在能看到连接的队列。
- HTTP/1.1 隧道和 HTTP/3 不变：前者本来就把连接接管为 relay；HTTP/3 的流由 QUIC 限速。
- 本改动关闭 akit decisions-pending 第 67 行；该行在 akit 的 pin 移动时划掉。

## 补记：测试在负载下的停顿出在内核（2026-12-04）

gpu51 上与测试副本并行、外加 CPU 压力时，该测试约每 40 到 120 次失败一次，现象总是相同：客户端
的写约 31 s 后超时。停顿期间的快照（`Engine::connections` 和 `ss`）显示：代理已读完内核交给它的
全部数据、全部回显、自身队列为空；客户端 socket 的接收缓冲被测试固定为 64 KiB（`SO_RCVBUF`，会
锁定它），已超出这个缓冲，6 s 没有确认任何数据，重传在退避。跟踪 `skb:kfree_skb` 得到丢包原因：
先是锁定的缓冲没有内存容纳的窗口内数据（`PROTO_MEM`），之后代理的每个段都已超出客户端的窗口，被
Linux 7.0 以 `TCP_INVALID_SEQUENCE`、`TCP_INVALID_END_SEQUENCE` 或 `TCP_OLD_SEQUENCE` 整段丢弃，
其中的确认不被处理。客户端的写方等这些确认，读方等写方。gpu51 的 `lo` MTU 为 1500，使超出更容易
发生。未锁定的接收缓冲则会增长以容纳窗口内数据。

测试不再锁定接收缓冲。两端都以固定的 64 KiB 发送（`SO_SNDBUF`；代理 accept 的 socket 继承监听
socket 的设置），在 Linux 上两端的接收窗口都用 `TCP_WINDOW_CLAMP` 限制为 64 KiB——它限制通告的
窗口，不限制可容纳的内存。去掉 relay 标记后测试照旧失败（gpu51 上 work stealing、event loops、
io_uring 合计 12 次失败 11 次，旧设置为 12 次失败 10 次；macOS 3 次全失败）；保留时在同样负载下
3600 次全部通过。停下来的从来不是 akio。
