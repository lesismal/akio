# ADR-207：epoll 上的 WebSocket 回显：读结束时写出批量数据，单块数据用 `send`

[English](207-ws-echo-epoll-writes.md) | 简体中文

状态：已接受（2026-11-30）。对应 HttpArena 2026-11-30 报告第 7 节第 5 条。

## 背景

2026-11-30 的 HttpArena 测试（gpu51，服务端 8 个 CPU）中，采用工作窃取调度（ADR-104 起的默认值）的 akio 在
echo-ws 上比 aegon 低 17–20%，512 连接时只有事件循环模式的 0.880 倍。ADR-114 已经找到每条消息的开销（UTF-8
校验、去掩码、每次读一次发送），原计划的下一步是让发送走 io_uring 的 ring。

这个计划用不到工作窃取上。工作窃取只用于 epoll 和 kqueue 的监听器，io_uring 总是用事件循环
（`crates/akio/src/lib.rs` 的 `bind_one`）；HttpArena 条目除非设置 `AKIO_BACKEND=uring`，否则跑在 epoll 上。
io_uring 本来就已经经由 ring 发送（ADR-106）。

gpu51 上的 `perf`（echo-ws-pipeline，512 连接，4 秒，两种调度，`main` 4eedcbd6）：

| | 工作窃取 | 事件循环 |
|---|---:|---:|
| 消息/秒 | 15.53 M | 17.28 M |
| 每次读的 `recvfrom` / `writev` | 1 / 1 | 1 / 1 |
| 每次读的消息数 | 约 16 | 约 16 |
| 每条消息的指令数 | 1853 | 1795 |
| 每条消息的周期数 | 2323 | 2252 |
| 忙碌的 CPU（共 8 个） | 约 7.4 | 8 |
| 4 秒内的 `futex` / 上下文切换 | 45 k / 45 k | 100 / 841 |

两种调度每条消息做的工作几乎一样（+3%）。差距主要来自工作窃取在 worker 停放、唤醒时闲置的 CPU 时间，这是调度机制本身，
本次不动它（负载均衡和稳定性优先；就绪延迟另有一项在做）。帧是 5 字节左右的文本，去掩码和 UTF-8 校验的开销在函数调用上，
不在数据量上，用 SIMD 也没有帮助。用户态符号：`WsSession::on_data` 3.3%，`WsSender::send_data` 2.0%，
`unmask_copy` 1.1%，`from_utf8` 0.9%；内核的系统调用进出约 10%。

在 epoll 上还能省的是每次读的开销：系统调用和它前后的复制。

## 决定

1. **单块数据用 `send`。** `ConnInner::write_queue` 在队列只有一个字节块时用 `send` 代替 `writev`。在 socket 上，
   `writev` 要先走文件写路径（导入 iovec、写检查、修改通知）才到 socket；`send` 直接到 socket。回显或一批回复正好是一块。
   两块及以上仍用 `writev`。
2. **读结束时写出批量数据。** 普通 WebSocket 会话（ADR-114）在一次读期间收集 handler 发送的内容，原来在事件循环的
   cork 下交给连接的队列，由事件循环在 `on_data` 之后写队列：先复制进池化缓冲区，再写，再把缓冲区还给池。
   `ConnInner::send_admitted_last`（文档隐藏，只供事件循环线程在该连接的回调里调用）在队列为空时直接写出：事件循环的
   cork 只是为了合并一次回调发送的内容，而这批数据就是剩下的全部。队列里已有数据时排在后面，应用自己调用的 `cork`
   会保留它，使用 ring 发送（ADR-106）时照旧进队列交给 ring。读期间其他线程发送的内容（late 队列）和关闭帧仍按顺序跟在后面。
考虑过但没有做：
- ASCII 文本跳过 `from_utf8` 需要 `from_utf8_unchecked`，而 akio-ws 是 `#![forbid(unsafe_code)]`；这项校验只占 0.9%。
- 用 SIMD 去掩码和校验 UTF-8：消息太短，没有意义。
- 去掩码的尾部按字处理（把最后一个 8 字节字之后的字节补成一个字，异或一次再拷回）。下面测量的分支里有这项改动；之后的微基准
  （`rustc -O -C target-cpu=native`，Apple M 系列）显示 3–7 字节时它要 4.6–7.0 ns，逐字节循环只要 1.6–2.4 ns，两次变长复制
  变成了 `memcpy` 调用；A/B 的 profile 里 `unmask_copy` 也从 1.1% 升到 1.7%。这项已撤掉，保留逐字节循环。
- 工作窃取调度器里的任何改动（停放、poller、round 的排队方式）。

## 影响

gpu51 上的 HttpArena 同轮 A/B，3 轮（`akio-steal` = `main`，`akio-steal-we` = 本分支，都是 epoll 上的工作窃取）：
见 docs/BENCHMARKS.zh-CN.md 的“epoll 上的 WebSocket 回显（ADR-207）”。

| 场景，连接数 | `main` | 本分支 | 比值（中位数） | 各轮 |
|---|---:|---:|---:|---:|
| echo-ws 512 | 1,069,223 | 1,124,816 | 1.052 | 1.038–1.071 |
| echo-ws 4096 | 1,143,325 | 1,193,971 | 1.044 | 1.042–1.046 |
| echo-ws 16384 | 958,876 | 1,015,920 | 1.059 | 1.059–1.087 |
| echo-ws-pipeline 512 | 15,738,310 | 16,402,144 | 1.042 | 1.015–1.052 |
| echo-ws-pipeline 4096 | 16,489,484 | 16,910,406 | 1.026 | 1.023–1.027 |
| echo-ws-pipeline 16384 | 14,040,133 | 14,537,150 | 1.035 | 1.033–1.044 |
| echo-ws-limited 512 | 791,139 | 794,629 | 1.004 | 1.004–1.019 |
| echo-ws-limited 4096 | 796,331 | 808,799 | 1.016 | 1.016–1.026 |

echo-ws（每次读一条消息）提升 4–6%，echo-ws-pipeline 提升 3–4%，echo-ws-limited（每 10 条消息重连一次，瓶颈在压测器）
提升 0–2%。与 2026-11-30 那次运行中的事件循环模式（512 连接 1.25 M）相比，工作窃取仍然落后：剩下的差距是上面说的 worker 停放。

服务端 CPU 上的 `perf stat`，4 秒，512 连接，同样的镜像（`main` / ADR-207）：

| | echo-ws-pipeline | echo-ws |
|---|---:|---:|
| 消息/秒 | 15.78 M / 16.50 M | 1.09 M / 1.11 M |
| 每次读的 `writev` | 1 / 0 | 1 / 0 |
| 每次读的 `sendto` | 0 / 1 | 0 / 1 |
| 每条消息的周期数 | 2359 / 2260（−4.2%） | 34.3 k / 32.6 k（−4.8%） |
| 每条消息的指令数 | 1855 / 1814（−2.2%） | 22.7 k / 21.7 k（−4.5%） |

上面的 A/B 和这些数据都来自带“去掩码尾部按字处理”的分支（见上），那项改动吃掉了一点收益；最终合入的代码用逐字节循环。


- 改动在两种调度共用的写路径和 akio-ws 里，事件循环模式同样受益（同样是每次读一次接收、一次发送）。
- 单块数据用 `send` 适用于 epoll 和 kqueue 上的所有协议，包括 HTTP/1 响应。
- `send_admitted_last` 不在 semver 承诺之内（`#[doc(hidden)]`，与 `send_admitted` 一样）。
- 测试：`crates/akio-core/tests/send_last.rs`（事件循环 cork 下立即写出；排在已入队数据之后；保留应用的 cork；
  ring 模式交给 ring；连接关闭中时拒绝）；akio-ws、akio-http 的 WebSocket 测试（ws、ws_abort、ws_pacing、h2_ws）和 akio-core 的测试都通过。
