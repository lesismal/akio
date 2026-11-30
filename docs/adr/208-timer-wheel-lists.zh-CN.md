# ADR-208：时间轮的槽改为侵入式链表，以及每请求定时器的开销

[English](208-timer-wheel-lists.md) | 简体中文

状态：已采纳（2026-11-30）。对应 2026-11-30 HttpArena 报告第 7 节第 6 条
（[bench/results/httparena-2026-11-30](../../bench/results/httparena-2026-11-30/report.md)）。

## 背景

HttpArena 的 `async` profile 在 32,000 个保持的连接上发送 `GET /delay/10`，条目用循环定时器
（`Context::after`，ADR-103）回复每个请求。2026-11-30 那次测试中，work stealing 约 707k req/s，event loops
603k，viltrum 881k。报告要求查清几万个并发定时器在定时器结构上的开销（挂定时器、取消、触发、唤醒），
work stealing 下触发的定时器在各 worker 之间怎么分布，以及分层时间轮、批量触发、每个定时器不分配内存
能否让定时器更便宜。

此前的实现：
- `akio-timer::Wheel` 已经是分层的（4 级、每级 64 个槽，外加一个溢出链表），每个槽是一个装 slab 下标的
  `Vec<u32>`。触发一个 tick 时会把这个槽的 `Vec` 拿走并释放，所以每圈收到 *n* 个定时器的槽，每 64 个 tick
  都要把向量重新长一遍。取消的定时器仍留在槽里，它的 slab 项也一直占着，直到轮到那个槽：一个 30 s
  的单请求截止时间在 5 ms 后被取消，它的 slab 项仍要占 30 s，于是 slab 随“请求速率 × 截止时间”增长。
  `next_deadline` 最多要扫 64 个槽。
- work stealing 的 worker 每次循环都调用 `akio_core::timer::fire`。它把轮里存放到期任务的缓冲区拿出来，
  没有任务到期时（几乎每次都是这样）就把它丢掉，下一次真正触发时再重新分配。
- 每个定时器是一个 `Box<dyn FnOnce()>`：每个定时器一次分配。

先做了测量（gpu51，HttpArena 条目 `akio-steal`，`async`，在这个 profile 的负载下跑 2 s 的 `perf stat` 和
`perf record`）：
- **分布**：work stealing 下每个 worker 都是 100%（8 个 `akio-io-w*` 线程在同样 2.25 s 内跑了 222 到 224 个
  tick，满值 225）。定时器在设置它的 worker 上触发，而 work stealing 按负载把请求分给 worker，所以定时器
  也按同样的方式分布：没有不均衡需要修。event loops 下 8 个循环也都是 100%。
- **时间花在哪里**：服务端 79% 的 CPU 在内核里（回环上的 TCP、conntrack、AppArmor 的 socket 检查、系统
  调用的进出），每个请求恰好一次 `recvfrom`、一次 `sendto`；17% 在 akio 里。其中定时器代码本身
  （`timer::fire` 0.31%，以及内联进它和 `Context::after` 的时间轮）不到 0.5%，所有内存分配（`mi_malloc`、
  `mi_free`）约 0.3%，读时钟（`[vdso]`、`Timespec`）约 2.5%，其中定时器占每请求两次读（`after` 和 `fire`）。
- **时间轮单独测**（`akio-timer` 的 `wheel-bench` 示例）：挂着 4,000 个定时器时，挂一个并触发约 4 ns；
  相对每请求 11 µs 的 CPU，这是噪声。
- **event loops**：同样条件下 581k req/s，86% 的 CPU 在内核里，每个请求约 12.0 µs 内核时间，work stealing
  是 9.2 µs。一个循环一次 poll 出 1,000 到 2,000 个就绪连接（每个循环每秒 70 次 `epoll_wait`），每批只触发
  一次定时器，约每 14 ms 一次，所以 10 ms 的定时器最多要多等一批。周期更长（32,000 个连接 / 581k = 55 ms，
  work stealing 是 46 ms）也让 TCP 更贵：每个请求线上 3.06 个报文段，work stealing 是 2.81 个（迟到的响应之前，
  对请求的确认被单独发了出去）。

所以这个 profile 测的不是定时器结构，而是内核处理每个请求的工作量。

## 决定

1. **时间轮的槽改为穿过 slab 的侵入式双向链表**（每项记录 `prev`、`next` 和所在链表的位置；每个槽有头和尾）。
   slab 长到当前挂着的定时器数目之后，挂定时器不再分配内存；取消时立即把项摘下并释放，所以 slab 里只有
   挂着的定时器，而不是挂过的所有定时器。同一个 tick 到期的定时器按挂的顺序触发（除非其中某个是期间从更高
   一级降下来的；以前同 tick 的顺序是不确定的）。
2. **每级一个位图**，记录哪些槽里有定时器：`next_deadline` 变成 O(1)（在第 0 级内是精确值，否则是下一个
   64-tick 边界，和以前一样），`advance` 从一个有定时器的第 0 级 tick 或 64-tick 边界直接跳到下一个，
   不再逐 tick 前进。
3. **`timer::fire` 在没有任务到期时保留它的到期任务缓冲区**。
4. 不改的部分：
   - 定时器仍在设置它的 worker 上、在每次 worker 循环的开头内联触发。把到期的定时器放进 worker 的运行队列
     （让别的 worker 能偷走）会改变工作的分配方式，这是维护者希望保持不动的；而且本来就没有不均衡。
   - 每个定时器一个 `Box`。把闭包内联存放需要 `unsafe`（akio-core 和 akio-timer 都禁止），而这里所有分配
     加起来约占 CPU 的 0.3%。
   - 读时钟。`after` 必须读时钟才能保证不提前触发；`fire` 不读时钟就无法知道截止时间是否已过。复用本次
     循环早些时候读到的时间，会让定时器晚触发，晚多少取决于中间那个任务跑了多久。
   - 不改 API。

## 影响

- `akio-timer` 的 `Wheel` API 不变。所有使用它的地方都同样受益：epoll、kqueue、io_uring、UDP 以及
  work-stealing poller 的引擎定时器（空闲、写、连接、握手超时），还有循环定时器。每个挂着的定时器多占
  10 字节（链接和位置），内存上限取决于挂着的定时器数。
- 微基准（gpu51，`cargo run --release -p akio-timer --example wheel-bench`，绑定一个 CPU，5 遍取中位数，
  两轮；单位 ns/次，旧时间轮 / 新时间轮）：挂 10 个 tick 后的定时器并触发，4,000 个挂着：4.1 / 4.7（挂和释放时
  要写链表的链接）；在 32,000 个中取消并重挂一个 60 s 定时器：19.3 / 13.1；`next_deadline`：1.1 / 0.8。
  单请求截止时间（每 tick 3,200 个，30 s 后到期，5 个 tick 后取消：16,000 个在用，交替 3 次）：每个截止时间
  16.4 / 6.7 ns；旧时间轮在 1,600 万个截止时间之后常驻内存涨了 573 MiB（每个取消的项都要留到 30 s 后它的槽
  轮到时），新时间轮是 4 KiB。这种用法（每个请求一个截止时间，按时回复就取消）正是循环定时器模块文档里建议的，
  恢复的上限就是规则 7 要求的。
- HttpArena A/B（gpu51，同一次运行，4eedcbd6 的 `akio-steal` 对比用本改动构建的同一条目 `akio-wsasync`；
  3 轮，顺序交替，每轮一个独立的 `quiet.sh` 窗口；每轮比值，加粗为中位数）：`async` 1.005 / 1.001 / 1.003
  （**1.003**；702k、694k、688k req/s 对 706k、695k、690k），`baseline` 1.010 / 0.998 / 0.997（**0.998**），
  `latency-10k` 每请求 CPU 0.947 / 0.998 / 1.019（**0.998**；中位数 11.78 µs 对 11.98 µs），p99 相同。
  端到端没有可测的变化，与剖析的预期一致。表格见 docs/BENCHMARKS.zh-CN.md。
- `async` 还能提升的地方（不在定时器）：内核处理每个请求的工作（回环上一次 `recvfrom` 和一次 `sendto`，
  路径上有 conntrack 和 AppArmor），以及 `Context::detach` 周围的用户态请求路径（约 2%：共享请求、把参数装箱、
  它带着的 `Finish`）。在 io_uring 上接收走 ring（ADR-103 测得那个条目比 epoll 快 28%）。
- 对 event loops（报告后续第二批工作）：时间轮的改动原样适用。那里关键的是定时器何时触发：每个 poll 批次
  一次。如果在大批次中每处理 *n* 个事件就触发一次到期定时器（像 work-stealing 的 worker 在任务之间做的那样），
  定时器最多晚 *n* 个事件，而不是一整批。
