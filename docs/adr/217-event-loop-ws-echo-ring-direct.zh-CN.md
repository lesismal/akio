# ADR-217：事件循环下的 WebSocket 回显；大队列不走环形发送

[English](217-event-loop-ws-echo-ring-direct.md) | 简体中文

状态：已采纳（2026-12-01）；决定（2）已被 ADR-220（事件循环默认使用 io_uring）取代。2026-12-01 HttpArena 报告 EventLoops 后续的第 3 项。

## 背景

2026-12-01 的 HttpArena 测试（[报告](../../bench/results/httparena-2026-12-01/report.md) §4）中，akio
的事件循环条目（`AKIO_DEFAULT_SCHEDULING=event-loops`，epoll）在 512 连接下 WebSocket 回显
1.31M 条/秒，aegon 是 1.50M（0.87）。`echo-ws-pipeline` 是 0.88。ADR-207 已经把共用的写路径
降到每次 flush 一次 `send`。

在 gpu51 上 profile（gcannon `--ws`，512 连接，服务端 8 个 CPU，负载下 `perf stat` 4 秒）：

| 服务端 | 条/秒 | 4 秒内的系统调用 | 内核占 cycles |
|---|---:|---|---:|
| akio，事件循环，epoll | 1.30M | 4.94M `recvfrom` + 4.94M `sendto`，95k `epoll_wait` | 93.6% |
| akio，事件循环，io_uring | 1.46M | 179k `io_uring_enter` | 93.8% |
| aegon（io_uring，multishot recv，环形发送） | 1.50M | 151k `io_uring_enter` | 96.3% |

每个连接每个来回只有一条小消息，epoll 每条消息要一次 `recvfrom` 和一次 `sendto`，这是就绪式
I/O 的下限。三个服务端花掉的 cycles 一样多。这台 Zen 4 主机开着 SRSO 缓解，每次系统调用的进出都
很贵（epoll 下最高的内核符号是 `entry_SYSRETQ_unsafe_stack`），所以差距在进内核的次数，不在 akio
的用户态代码（不到 7% 的 cycles）。akio 的 io_uring 后端已经像 aegon 一样批量进出（multishot
recv、环形发送：ADR-106），差距只剩 2.7%。

同一构建在 epoll 和 io_uring 上（都是事件循环）跑 3 轮、21 个 profile 的 A/B：io_uring 在
`echo-ws`（1.07–1.12×）、`echo-ws-pipeline`（1.05–1.12×）、`baseline`（1.13×）、`async`
（1.36×）上领先，但 **`static-h2` 落后（0.77–0.80×，内存是 4 倍）**，`json-tls`、`static-tls`
落后约 1%。

`static-h2` 的损失：HTTP/2 over TLS，每连接 32 个流，压缩过的静态文件。一次读 32 个请求，产生约
500 KB 密文。256 连接下 `perf`：两个后端 cycles 相同，epoll 790k req/s，io_uring 640k；io_uring 下
`_copy_from_iter`（内核把字节拷进 socket）占 9.9% 的 cycles，epoll 下 4.5%，而且搬的字节更少；RSS
470 MB 对 160 MB。环形发送要等循环下一次进内核时才提交，那时这一批的所有连接都已经跑完。一个
handler 刚加密完、还在 CPU 缓存里的 500 KB，已经被其他连接的响应挤出去，内核只能从内存读回来。
epoll 下 `sendto` 紧跟在 handler 之后。`AKIO_URING_SENDS=write`（由循环直接写，不用环形发送）证实
了这一点：`static-h2` 752k，`_copy_from_iter` 4.4%；但 `echo-ws` 降到 1.38M，因为小消息这时每条
都要一次系统调用。

## 决定

1. **flush 时队列里有至少 64 KiB，就由循环立即写出，即使连接用环形发送**（`akio_core::conn` 的
   `RING_DIRECT`）。不到这个量，照旧描述一次环形发送。环形发送的其余逻辑不变：每连接最多一个发送
   在途；直接写只写出一部分时，剩下的留在队列里；`EAGAIN` 挂上 `POLLOUT` poll；下一次 flush 再按
   队列里的量决定。64 KiB 介于一批小响应的量（`echo-ws-pipeline` 一次读远不到 1 KiB）和大响应的量
   （`static-h2` 几百 KB）之间；每 64 KiB 以上一次系统调用，比从内存读回这些字节便宜。
2. **库在事件循环下的默认后端仍是 epoll。** 有了（1），io_uring 在大多数测到的 profile 上领先或
   持平，但在 TLS 和 HTTP/2 上比 epoll 慢约 1%（`static-h2` 0.98–0.99×，`json-tls`、`static-tls`
   0.99×，`baseline-h2` 0.99–1.00×），`echo-ws-limited` 也是（0.99–1.00×）。按协议变化的默认不值
   得，而且容器常常拒绝 io_uring（seccomp、`memlock` 限制），那时默认也只会悄悄退回 epoll。服务大量
   小消息的应用用 `.backend(Backend::IoUring(..))` 或 `AKIO_DEFAULT_BACKEND=uring` 选择它。
3. **HttpArena 的事件循环条目用 io_uring**（镜像里 `AKIO_BACKEND=uring`）。有了（1），这消除了
   WebSocket 的差距，代价是 TLS profile 上约 1%。

work stealing 不受影响：它的连接从不用环形发送（`io_uring` 总是跑事件循环），所以（1）在那里什么
也不改变。

## 后果

- 同次运行的 HttpArena A/B，3 轮，顺序轮换（`main` 为 `478f3d34`）。对比 io_uring 上的 `main`，
  这次改动让 `static-h2` 到 1.22×（256 连接）和 1.27×（1024），其余 18 个 profile 与连接数组合都在
  ±1% 以内。对比 epoll 上的 `main`（本 ADR 之前的条目），事件循环条目：
  - `echo-ws` 1.12×（512c，1.31M → 1.46M，aegon 1.50M 的 0.97），1.11×（4096c），1.06×（16384c）。
  - `echo-ws-pipeline` 1.12×（512c），1.10×（4096c），1.06×（16384c）。
  - `baseline` 1.13×，`pipelined` 1.06×，`async` 1.35×，`json-comp` 1.04×。
  - `static-h2` 0.98–0.99×，`json-tls`、`static-tls` 0.99×，`baseline-h2` 0.99×，`echo-ws-limited`
    0.99–1.00×。
- work stealing 下这次改动不起作用（见 BENCHMARKS 中 work stealing 的几行）。
- io_uring 上的大响应现在和 epoll 一样，每个由循环 `send` 一次。一个循环给很多连接排了大响应，就
  要那么多次系统调用；这是趁字节还在缓存里拷贝的代价，每次 64 KiB 以上，相对拷贝很小。
- `akio-core` 的测试 `a_large_queue_is_written_now_with_ring_sends` 守住阈值两边的行为。

## 考虑过的方案

- **让 io_uring 成为事件循环的默认后端。** 暂不采用，见决定（2）。
- **大队列时立即提交环形发送**（每次大 flush 一次 `io_uring_enter`）。和一次 `send` 是同样的系统
  调用，还多一个完成事件要处理；没有收益。
- **大发送用 `SEND_ZC`。** 之前测过（BENCHMARKS 的“io_uring 特性评估”），没有采用；零拷贝发送
  不会经缓存读回字节，但每次发送多一个完成事件，而且缓冲区要一直保留到对端确认。
- **减少 epoll 小消息的系统调用。** 每条消息一次 `recvfrom` 和一次 `sendto` 已经是就绪式 I/O 的
  下限；只有完成式 API 能跨连接批量。

详见 [BENCHMARKS](../BENCHMARKS.zh-CN.md)。
