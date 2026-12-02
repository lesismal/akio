# ADR-229：HttpArena `async` 32000 连接：`Finish` 只在有内容时才装箱，每批定时器读一次 `Date`

[English](229-async-32k.md) | 简体中文

状态：已采纳（2026-12-03）。来源：HttpArena 2026-12-02 复测，`async` 32000c。

## 背景

2026-12-02 的 HttpArena 复测（`bench/results/httparena-2026-12-02/report.md` 第 3 节）中，akio 的事
件循环条目在 `async` 下只有 viltrum（877k req/s）的 0.927。这个场景有 32000 个连接，每个请求在
10 ms 后应答（`GET /delay/10`）。akio 跑在 io_uring 上，CPU 772%，cgroup 内存峰值 327 MiB；viltrum 的峰
值是 224 MiB。条目的应答方式是 `ctx.after(10ms, |d| d.respond(..))`，路径为：循环定时器 → 分离
（detach）的上下文 → 响应直接编码进发送队列（ADR-223）。

剖析在 gpu51 上用 `quiet.sh` 进行：用 HttpArena 自己的脚本，服务端占 CPU 0-3,8-11；负载运行期间
`perf stat` 采 5 s、`perf record` 采 3 s。对象是 main 的两种后端，以及 viltrum：

| | io_uring | epoll | viltrum |
|---|---:|---:|---:|
| 剖析时 req/s | 740k | 638k | 797k |
| 每请求周期 | 51.7K | 61.6K | 49.1K |
| 每请求内核周期 | 43.3K | 51.5K | 43.3K |
| 每请求用户态周期（akio + libc + vdso） | 8.4K | 10.1K | 5.8K |
| 每请求系统调用 | 1.09 | 2.0 | 1.95 |

三者的服务端 CPU 都接近 100%，所以吞吐由每请求周期数决定。

- **io_uring。** 内核部分与 viltrum 相同。差距是每请求约 2.6K 用户态周期，而且很分散：没有哪个符号超
  过样本的 1.2%。超过 0.3% 的有：
  - `Session::on_data`、`process`、`dispatch` 和路由；
  - `ConnInner::send_owned`；
  - `Response::with_body` 和 `encode`；
  - `Context::detach`、`Detached::respond`、`Out::deliver`，以及 `Finish` 的析构；
  - `timer::fire`；
  - 读时钟：vdso 的 `clock_gettime` 约 0.5%，`Timespec::sub_timespec` 约 0.2%，另有 `read_tsc`。
- **epoll。** 系统调用数与 viltrum 相同（每请求一次 `recv`、一次 `send`），但每请求多出 8.2K 内核周
  期。多出的部分不在 epoll 本身，而是分散在逐包处理的 TCP 和 netfilter 路径上：`tcp_v4_rcv`、
  `aa_inet_msg_perm`、`__tcp_transmit_skb`、conntrack、`tcp_data_queue`。这些开销来自多出来的 TCP 段
  ，而多出的段是延迟造成的，不是 akio 的写法造成的（见附录）。
- **内存。** cgroup 的内核内存和 socket 内存与 viltrum 相当。差距全在匿名内存，也就是 akio 自己的内
  存：峰值时 io_uring 约 115 MiB，epoll 约 78 MiB。它由两部分组成：
  - **io_uring 预留接收缓冲**（provided buffers）：每个循环 1024 × 16 KiB，每块的首页都被接收操作写
    过，所以每个循环约 4 MiB 常驻，8 个循环共 32 MiB。epoll 没有这一项。
  - **每连接的堆**：在本地循环上用计数分配器测量条目的处理逻辑。一个空闲的 keep-alive 连接约 1.3 KiB
    ，包括循环里的连接项、`ConnInner`、HTTP 会话及其读缓冲状态。每个等待定时器的请求再加约 0.95 KiB
    ，包括请求本身、参数、分离的上下文、定时器任务和内联的 `Finish`。32000 个请求都在等待时，约为
    30 MiB。

`Detached` 把 `Finish` 内联存放，约 200 字节，装着响应的过滤器、额外字段、`Date`/`Server` 的选择、
tracing span、请求的异步任务和观察者。对普通处理函数来说，这些字段全是空的，但这 200 字节仍要搬进定
时器任务、保留 10 ms、再搬出来，最后逐字段析构。另外，读之外发出的每个响应，其 `Date` 字段都要用一次
新的 `SystemTime::now()` 来格式化。一次读会为该读内的请求固定时钟（ADR-215），但定时器发出的响应不在
读里。

## 决策

1. **`Finish` 只在有内容时才装箱**（akio-http `context`）。`Detached.fin` 改为 `Option<Box<Finish>>`
。`detach()` 只在至少有一个字段被设置时才装箱；可能设置字段的有过滤器、额外字段、已开始的响应、时间
头、span、异步任务和观察者。`respond` 和 `stream_response` 把它取回；没有时就从 `Finish::new()` 开始
。这样，普通的分离请求在等待期间小约 200 字节，detach 和 respond 时搬动的字节也少同样多。带过滤器或
span 的请求多付一次分配，而这些功能本身很少用到。
2. **每批循环定时器只读一次 `Date`**（akio-core `timer`、akio-http `message`）。`timer::fire` 给它在
一个线程上执行的每批到期定时器编号。新增的隐藏接口 `timer::firing()` 返回当前批次的编号，不在批次中
时返回 0。`with_http_date` 只在以下情况重新读时钟：不在批次中、批次变了、或者还从没读过。因此同一批
里的所有响应共用一个 `Date`。一批定时器在几微秒内依次执行，这和一次读里的请求在固定时钟下共用读数的
时间窗口相当。`Date` 的精度是一秒，所以误差至多是这一批自身的执行时间，与读内固定时钟已经接受的误差
界相同。定时器之外的路径不受影响。

两项改动都不改变线上格式，响应的字节与原来一致；也都不涉及工作窃取调度器。

## 备选方案

- **把事件循环 `IdMap` 里每个连接的 `LoopConn` 装箱。** 每连接约可省 130 字节，因为表的槽位按最大的
  项来定大小。但每个连接上的每个事件都要多跟一次指针，而 `async` 不是唯一的场景。没有做。
- **减少 io_uring 常驻的预留缓冲**（更小的 ring，或 4 KiB 的缓冲）。32000 连接时最多可省 32 MiB。但
  ring 用完时会返回 `ENOBUFS`，接收需要重新挂上。这些缓冲是按 16 KiB 读以及 `pipelined`、`upload` 场
  景定的（ADR-217），要改需要单独做覆盖所有场景的 A/B。留作后续。
- **缩小 `Request` 和 `Params`。** 可以进一步减少每个等待请求的 0.95 KiB，但它们是公开类型，属于
  API 变更，留给以后。
- **所有路径的 `Date` 都用粗粒度时钟**（每轮循环读一次）。可以省更多次时钟读取，但一轮循环不像一次读
  或一批定时器那样有界，一个耗时的回调就能把它拉长。

## 影响

gpu51 上用 `quiet.sh` 做同轮 A/B：HttpArena `async` 32000c，main（e2d122ea）对比本改动。两者都按
HttpArena 条目构建，分别跑在 io_uring 和 epoll 上；共 3 轮，每轮轮换顺序。吞吐取每次运行三遍中的最好
值，峰值来自服务端 cgroup 的 `memory.stat`：

| | io_uring main | io_uring ADR-229 | epoll main | epoll ADR-229 |
|---|---:|---:|---:|---:|
| req/s，第 1–3 轮 | 760k / 795k / 732k | 803k / 767k / 786k | 649k / 651k / 649k | 651k / 653k / 646k |
| req/s，平均 | 762k | **785k（1.030×）** | 650k | 650k（1.000×） |
| 匿名内存峰值 | 115 / 117 / 115 MiB | **112 / 110 / 114 MiB** | 78 / 79 / 80 MiB | **76 / 76 / 74 MiB** |
| cgroup 峰值 | 342 / 339 / 343 MiB | 332 / 338 / 332 MiB | 293 / 294 / 288 MiB | 300 / 294 / 286 MiB |

- 两种后端的匿名内存都减少约 3.7 MiB。其中约 1.5 MiB 可以用这 200 字节解释：在 650k–790k req/s 下，
  任一时刻约有 6,500–7,900 个请求在等 10 ms 的定时器（Little 定律）。其余来自分配器的尺寸分级（每个
  请求剩下的分配落进了更小的级别），以及轮次之间的噪声。
- io_uring 在 main 上各轮之间的波动约 ±4%，+3.0% 的平均提升在这个范围之内。epoll 吞吐持平，因为它的
  差距在内核里（见附录）。
- x86_64 测试矩阵（工作窃取、epoll 事件循环、io_uring）全部通过，只有一个例外：akio-uring 的
  `placed_ring_pins_the_sqpoll_thread`。它统计的是整机的 SQPOLL 线程，负载下会被其他进程的 ring 干扰
  。单独运行 5 次全部通过，而本改动没有碰 akio-uring。
- `async` 仍低于 viltrum。io_uring 上剩下的差距来自每请求路径整体偏宽，不是某一项成本；epoll 上是下
  面附录说的延迟 ACK 悬崖，吞吐有任何提升都会离它更远。

## 附录：epoll 下每请求的 TCP 段数

在 gpu51 上围绕一次 HttpArena `async` 运行做 `nstat` 统计。因为走回环，两端都计入；分母是 gcannon 计
入测量的那几遍的响应数：

| | 每响应发送段数 | 每响应延迟 ACK | 平均延迟 | req/s |
|---|---:|---:|---:|---:|
| viltrum | 1.019 | 0.002 | 36.6 ms | 868k–879k |
| akio，io_uring | 1.048 | | 37.6–39.5 ms | 807k |
| akio，epoll（main 与 ADR-229 相同） | 1.474–1.478 | 0.154 | 48.7 ms | 649k–652k |

对空闲 epoll 服务端上的一个 keep-alive 客户端抓包：每个请求一个段，每个响应一个段，服务端的 ACK 搭在
响应上。所以两种后端下 akio 都是一个响应一个段，多出来的段是内核发的 ACK。

每个连接同时只有一个请求在途，延迟就等于连接数除以吞吐：32000 / 650k ≈ 49 ms，超过了 Linux 延迟 ACK
的 40 ms 下限。一个请求等响应等了这么久，服务端内核会先为它发一个纯 ACK；这次定时器触发还会让套接字
退出交互（ping-pong）模式，之后的请求都被立即确认，直到恢复该模式。后半部分是根据内核延迟 ACK 处理函
数推断的，没有单独计数：延迟 ACK 占多出段数的约三分之一，其余就是这种快速 ACK。每多一个段，两端都要
多走一遍 TCP 收发路径和 netfilter，这就是那 8.2K 内核周期。

这是一个悬崖，不是 epoll 固有的成本。32000 连接时，吞吐低于约 800k req/s（32000 / 40 ms）就会掉下去
：viltrum 的延迟（37 ms）在下限之内，io_uring（38–40 ms）贴着下限，epoll（49 ms）越过了下限，越过之
后每个多出的段又让服务端更慢。所以该下手的是用户态吞吐。关掉延迟 ACK（`TCP_QUICKACK`）会让每个请求都
被立即确认，恰恰是要避免的开销；40 ms 下限只能用 BPF 或路由选项来改，一个库不应该去设置这些。
