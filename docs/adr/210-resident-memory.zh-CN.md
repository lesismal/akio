# ADR-210：空载服务端的内存去了哪里；worker 的读缓冲改为第一次读时分配

[English](210-resident-memory.md) | 简体中文

状态：已采纳（2026-11-30）。2026-11-30 HttpArena 报告第 7 节第 7 项
（[bench/results/httparena-2026-11-30](../../bench/results/httparena-2026-11-30/report.md)）。

## 背景

2026-11-30 的 HttpArena 测试里，akio 条目在 `latency-10k`（1024 个连接，每秒 1 万请求，几乎空载）
的内存峰值（工作窃取）是 91 MiB，`baseline` 4096 个连接时是 139 MiB；viltrum 分别是 11 MiB 和 40 MiB，
fib 是 38 MiB。条目有 5 个 listener：HTTP/1.1 与 h2c、TLS HTTP/1.1、TLS HTTP/2、QUIC。每个
listener 都设了 `.threads(8)`，所以在 8 个 CPU 上共有 42 个线程；分配器用的是 mimalloc。报告要求
拆开看 akio-buf 池、各 listener 和各 worker 的预分配、QUIC 状态、线程栈和分配器各占多少。

我们在 gpu51 上用条目的镜像测量（`httparena-akio-steal`，akio `4eedcbd6`，工作窃取，cpuset
`0-3,8-11`）。在 HttpArena 自己的压测过程中，每 0.5 秒采样一次容器 cgroup 的 `memory.stat` 和进程的
`AnonHugePages`：

| | anon | 其中大页 | sock | 线程 |
|---|---:|---:|---:|---:|
| 空载 | 77 MiB | 76 MiB | 0 | 42 |
| 空载，`MIMALLOC_ALLOW_THP=0` | 7 MiB | 0 | 0 | 42 |
| `baseline` 4096c | 81–86 MiB | 70–80 MiB | 15 MiB | 42 |
| `baseline` 4096c，关 THP，TCP listener 共用一组线程 | 11–13 MiB | 0 | 15 MiB | 18 |

- **大头是 mimalloc 的大页。** mimalloc 3.3（`mimalloc` crate 0.1）默认开着 `allow_thp`：它把
  1 GiB 的 arena 标成 `MADV_HUGEPAGE`，而 gpu51 内核的 THP 是 `madvise` 模式。于是每个线程最初的
  几次分配都会整块换入 2 MiB 的页：76 MiB 的大页里只装了约 6 MiB 的堆。每个线程的堆各占各的页，
  所以线程数会把它放大。
- **线程。** 条目给每个 listener 都写了 `.threads(threads)`，于是每个 TCP listener 各有一组 8 个
  worker（ADR-130：显式指定线程数就不再共用）。这样共有 32 个 TCP worker，再加 8 个 QUIC 线程，
  在某一项测试里大多一轮都不跑。线程栈只占 `anon` 的一小部分（akio 的堆连同线程栈一共约 6 MiB）。
- **每个 worker 的预分配。** 工作窃取的 worker 启动时就分配 64 KiB 的读缓冲（`Config::read_buffer`）。
  堆由 THP 支撑时，不管读没读过，它所在的大页都会被换入。
- **akio-buf 池和 QUIC 状态**都在空载时那约 6 MiB 的堆里：池只在连接发送时才填充（ADR-190 限制了
  上限），没有对端时 QUIC listener 也没有任何按对端保存的状态。
- **socket 缓冲**（回环上 4096 个连接约 15 MiB）属于内核，但计入容器的内存。
- **分配器的保留。** 跑完 JSON 那几项后，`anon` 一直停在峰值（关 THP 时 62 MiB），负载结束后、
  直到下一项测试开头的空闲阶段都是如此。空闲的 worker 不会调用分配器，分配器就留着已释放的内存。

## 决定

1. **工作窃取的 worker 在第一次读时才分配读缓冲**，而不是启动时就分配。`RConn::read` 本来就会把
   缓冲调整到当前的 `read_buffer`（ADR-108），所以从空缓冲开始只改变了分配的时间。事件循环仍在启动
   时分配；EventLoops 那一批可以在 `reactor.rs` 里做同样的改动，不过那里的读路径还没有在每次读时检查大小。
2. **akio 不定分配器策略。** akio 不选全局分配器，所以既不关 THP，也不在空闲时调用 `mi_collect`。
   性能调优指南新增一节常驻内存（book 的 `performance.md` 第 9 节），说明 THP 的影响和检查方法
   （`AnonHugePages`）；同时修正了线程一节，那里还写着每个 listener 默认每核一个线程，而自 ADR-130
   起 listener 默认共用一组线程。
3. **HttpArena 条目**去掉 TCP listener 上的 `.threads(threads)`，改为在 engine 上设 `io_threads`，
   让 4 个 TCP listener 共用一组线程（42 个线程 → 18 个）；镜像里设 `MIMALLOC_ALLOW_THP=0`
   （[bench/results/httparena-ws-memory-2026-11-30/tools](../../bench/results/httparena-ws-memory-2026-11-30/tools)）。

工作窃取的调度机制本身不变：同样的 worker、队列、窃取和 driver。

没有做的：
- **按需创建或共用 akio-buf 池。** 它们在用到之前本来就是空的，并且每个线程有上限（ADR-190），
  空载时没有可省的。
- **worker 挂起时释放缓存。** 每秒 1 万请求时 worker 每秒要挂起几千次，每次挂起都释放，会在热路径上
  多出分配。要判断"空闲了很久"就得用定时器，而这里的定时器只是在替代一个缺失的信号。
- **QUIC 共用这组线程。** UDP listener 用的是另一种循环（ADR-130）。

## 影响

在 gpu51 上用 HttpArena 的 `benchmark.sh` 跑 3 轮，每轮内 6 个变体轮换顺序，每轮单独在
`quiet.sh run` 下运行。内存峰值取 HttpArena 的 `docker stats` 采样；每格是 3 轮最好一次的中位数：

| 测试 | 原样 | 关 THP | 共用线程组 | 两者 | 延迟分配读缓冲 | 三者全做 |
|---|---:|---:|---:|---:|---:|---:|
| latency-10k 1024c，MiB | 87 | 17 | 71 | 14 | 75 | **14** |
| baseline 4096c，MiB | 130 | 50 | 111 | 47 | 115 | **47** |
| json-comp 4096c，MiB | 155 | 54 | 134 | 53 | 143 | **52** |
| json-comp 16384c，MiB | 278 | 148 | 289 | 160 | 272 | **163** |
| json-tls 4096c，MiB | 186 | 99 | 168 | 95 | 184 | **99** |
| async 32000c，MiB | 418 | 308 | 414 | 298 | 417 | **306** |

相对"原样"的吞吐：各变体 baseline 0.991–0.996，json-comp 4096c 0.989–1.015，json-comp 16384c
1.004–1.020，json-tls 1.023–1.035，async 0.987–1.005；latency-10k 在所有变体里都达到了目标速率。
每个变体自己 3 轮之间的波动也有这么大（baseline 原样是 1.027M–1.034M）。akio 唯一的代码改动——延迟
分配读缓冲——单独做时，在堆由 THP 支撑的情况下，空载省 12 MiB、`baseline` 省 15 MiB；不开 THP 时
看不出差别。

- 条目和 viltrum 的空载 11 MiB、4096 个连接 40 MiB 已在同一量级（14 MiB 和 47 MiB）。4096 个连接时
  剩下的主要是 socket 缓冲（15 MiB）和约 12 MiB 的堆。
- 在 THP 为 `madvise` 模式的主机上用 mimalloc 3 的多线程程序都会有同样的现象；指南写了怎么检查。

## 验证

- `AKIO_DEFAULT_SCHEDULING=work-stealing` 下的 `cargo test -p akio`（macOS，kqueue）：41 个测试程序
  全部通过。Linux 上在 gpu51 跑工作区测试：工作窃取、事件循环和 io_uring。
- 测量数据：[bench/results/httparena-ws-memory-2026-11-30](../../bench/results/httparena-ws-memory-2026-11-30)
  （`raw/rows.txt`：每轮最好的一次；`raw/logs.tar.gz`：日志和 cgroup 采样，`*.mem`）。
