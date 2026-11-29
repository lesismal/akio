# ADR-185：QUIC 服务端的握手限制

[English](185-quic-handshake-bounds.md) | 简体中文

状态：已采纳（2026-11-27）。akit 的 A245。

## 背景

一次 QUIC 握手让服务端付出一个连接的状态、一次 TLS 握手（一次签名）以及最多三倍于所收字节的发送量，
而换来这一切的只是一个 Initial：发送方几乎不付代价，地址还可能是伪造的。fit 的隧道 hub 限制握手能占用
的资源：`handshake_timeout`（10 秒）丢弃未按时完成握手的连接；`max_handshakes`（64）限制进行中的握手数：
超过一半后，客户端须先用 Retry 证明自己的地址，使来自伪造地址的 Initial 最多占一半；全部占满后，新客户端
的 Initial 被丢弃（它会重发，等有握手结束后进入）。akit 的 hub 基于 akio-quic，需要同样的能力。akio-quic
已有 `ServerConfig::max_connections`（所有连接，超出以 `CONNECTION_REFUSED` 拒绝），以及进行中的握手达到
固定的 4096 个时发送 Retry（另有一个隐藏开关可总是发送），但握手耗时除了空闲超时之外没有限制，而客户端
发来的每个包都会刷新空闲超时。

## 决定

1. **`ServerConfig::max_handshakes(n)`**（默认 `DEFAULT_MAX_HANDSHAKES`，8192；`usize::MAX` 表示不限；
   0 视为 1）。端点本就统计进行中的握手（从新连接创建到其 `HandshakeDone` 或 `Drained` 事件，服务器的
   各个克隆共享）。对于新客户端的 Initial，在接入过滤器和 `max_connections` 之后：达到 `n` 时丢弃，不保留
   任何状态、不发送任何内容，并计入 `QuicServer::refused_connections()`；从 `n / 2` 起，没有有效令牌
   （Retry 的或 NEW_TOKEN 的）的客户端收到 Retry，与之前从 4096 起相同。默认值保持原来的阈值（8192 的
   一半），并在其上增加上限。选择丢弃而不是 `CONNECTION_REFUSED`：这种过载是短暂的（一次握手只需几毫秒），
   客户端自己的重传会在有空位时让它进入，与 fit 的监听一致；服务器满载时仍由 `max_connections` 以
   `CONNECTION_REFUSED` 拒绝。
2. **`ServerConfig::handshake_timeout(Option<Duration>)`**（默认 `DEFAULT_HANDSHAKE_TIMEOUT`，10 秒；
   `None`：只受空闲超时限制）。服务端连接创建时设定截止时间，握手被确认时清除（`confirm`，它同时通知
   端点）；它是 `poll_timeout` 中多出的一个定时器，到期时连接立即进入 drained 状态，不发
   `CONNECTION_CLOSE`，与空闲超时相同：handler 的 `on_close` 收到 `TimedOut`，端点忘记该连接，并释放它在
   `max_handshakes` 中的位置。这是关于时间的定时器，不是重试。仅为服务端设置（见“未做”）。
3. **不新增计数器。** 被丢弃的 Initial 计为被拒绝（客户端重发会再次计数）；`refused_connections` 的文档
   写明两种情况。

## 影响

- akit 的 hub 把其 QUIC 监听的 `handshake_timeout` 和 `max_handshakes` 映射到这两个设置上，在自己的配置中
  使用 fit 的默认值（10 秒、64）；握手之后连接在没有链路流的情况下能保持多久，仍由 akit 自己负责（自己的
  定时器，如同 fit 的 `streamWait`）。
- 行为变化：服务端的握手现在默认 10 秒后结束（之前只有 30 秒的空闲超时，而客户端每个包都会刷新它）；
  进行中的握手超过 8192 个时，新客户端需要等待，而不是全部接收。
- 代价：每个新客户端 Initial 多一次比较，服务端连接在握手确认之前定时器中多一个截止时间；之后每个包没有
  任何额外开销。DEV-PLAN 第 4 节写明了基准任务应测量的内容。
- 测试：akio-quic 的模拟（`handshakes_bounded_with_retry_past_half`：不到一半时直接进入，从一半起先 Retry
  再进入，达到上限时不作应答地丢弃，握手结束后重新有空位；`handshake_timeout_drops_a_stalled_handshake`：
  2 秒超时下停滞的握手在 2 到 4 秒之间以 `TimedOut` 结束，已完成的握手超过该时间后仍保留），以及
  `tests/limits.rs` 中经由会让握手停滞的 UDP 中继进行的测试（停滞的握手在超时内消失，已完成的保留，没有
  超时设置时不丢弃；`max_handshakes(2)` 下第二个客户端收到 Retry，第三个客户端等到停滞的握手超时后才进入，
  并计为被拒绝）。
- 未做：单独统计超时的握手（它们与空闲连接一样以 `TimedOut` 结束）；对无效的 Retry 令牌回应
  `INVALID_TOKEN`（仍与之前一样丢弃）；客户端的握手超时。

## 更新（2026-11-29）：对端的 UDP 套接字随其最后一个连接关闭

测量本 ADR 时（BENCHMARKS“ADR-184 至 190”），Initial 洪泛下服务端常驻内存 30 秒内上涨约 2 GB。
原因不是洪泛：来自 1024 个地址、每秒 300 个 Initial 只占 88 MB，受握手限制约束。原因是 4 个合法
客户端。它们每秒约拨号 9,500 次，每次用新端口，每个地址都在服务端留下一个 UDP 对端（`QuicServer`
为该地址保留的套接字，连同缓冲区约 10 KiB），而没有任何东西关闭它。每个都留到 akio 的
`udp_idle_timeout`（60 秒），最多到 `udp_max_peers`（65,536）。超过之后，监听器会丢弃新客户端的
数据报，繁忙的服务端于是不再接受新连接。

现在服务端按对端地址统计连接数。一个连接排空或迁移离开后，若该地址已没有连接，就关闭该对端的
套接字；该地址再发数据时会重新打开。到达正在关闭的套接字的数据报仍会处理。对它的应答可能随
套接字一起丢失，对端的重传随后会到达新的套接字。

同一负载只运行客户端时：之前 10 秒涨 1.36 GB；之后 89 MB，保持平稳；握手速率从每秒 9,400 升到
10,400。测试：`tests/limits.rs` 的 `a_drained_connection_takes_its_peer_socket_with_it`。它从新
端口建立 200 个短连接，然后检查服务端引擎的打开连接数回到 0。没有本改动时，等待会超时。

## 更新（2026-11-29）：确认前就关闭的连接释放其握手名额

客户端在发出 Finished 后立即关闭（在 `on_connected` 里，`quic-bench handshakes` 以前就这样做），
会让服务端的连接在服务端确认握手之前结束。该连接随后按初始 RTT 排空三个 PTO，约 3 秒，期间一直
计入端点的握手数。每秒几千个这样的客户端就会填满 `max_handshakes`，之后的 Initial 会收到 Retry
或被丢弃。现在，在确认前关闭或排空的连接会立即离开计数（`EndpointEvent::Closing`）：它排空期间
持有的只是连接 ID，而不是握手状态。测试：`tests/limits.rs` 的 `closed_handshakes_free_their_slot`。
设 `max_handshakes(2)` 时，连续 20 个这样的客户端都得到服务、无一被拒；之前第三个就会被丢弃。

`quic-bench handshakes` 现在用一个一字节请求及服务端的应答结束每次握手，这样关闭前服务端已确认
握手，测到的就是握手本身。之前测到的是服务端连接表填满的速度。
