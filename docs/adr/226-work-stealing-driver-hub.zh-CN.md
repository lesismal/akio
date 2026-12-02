# ADR-226：工作窃取：两个 driver，加一个供空闲 worker 等待的 hub

[English](226-work-stealing-driver-hub.md) | 简体中文

状态：已采纳（2026-12-02）。来自 HttpArena 2026-12-02 复测：工作窃取在 latency-1m 上的平均延迟。

## 背景

2026-12-02 的 HttpArena 复测里，工作窃取在 latency-1m（1024 个 HTTP/1 连接，每秒 100 万请求）上
每请求 CPU 是 7.37 µs，平均延迟却有 1084 µs，p99 是 9.4 ms；事件循环只要 162 µs。定额测试的评分里
平均延迟和 p99 各占四分之一，所以工作窃取约 70 分（满分 100），事件循环约 97 分。

driver 模式（ADR-104）下，工作窃取只有一个 *driver*：一个由锁保护、由 worker 自己 poll 的 epoll
实例。为了查清时间花在哪里，trace（`AKIO_WORK_STEALING_TRACE=1`）新增了三类计数器：每次 poll 时的
积压、steal，以及 worker 没有任务的时间。latency-1m 下每秒的数据：

| | 1 个 driver | 8 个 driver |
|---|---:|---:|
| 排队等待（入队 → 运行），平均 | 493 µs | 8 µs |
| poll 次数 · 每次的任务数 | 6.8k · 138 | 243k · 3.7 |
| poll 时所有 worker 队列里的任务数 | 559（最长队列 235，最短 5） | 0.1 |
| steal 次数 · 每次搬走的任务数 | 64k · 18.6 | 638k · 1.4 |

压测器在每个连接上同时只有一个请求，每个连接每 1.024 ms 一个。只有一个 driver 时，worker 池会停在
另一个稳定状态里，这个状态自己维持自己：
- 约 560 个任务一直排着，所以没有 worker 会闲下来；
- 没人闲下来，driver 就只在忙碌 worker 的固定间隔上被 poll（每 61 轮一次，而且大多数尝试拿不到锁）；
- 于是每次 poll 一次收集约 140 个连接，全部放进同一个队列，队列又保持很长。

连接落后于发送计划，收到响应就立即发下一个请求，负载变成闭环（延迟 ≈ 1024 / 100 万 ≈ 1 ms），
积压永远消化不掉。下面这些办法都试过了，排队等待都还停在 300–600 µs：
- 更频繁地 poll（每 16 轮）；
- 自旋更久；
- 队列满时跳过 poll；
- 把一次 poll 收集到的任务分到其他醒着的 worker 的队列里。

每个 worker 一个 driver 时队列一直是空的：批量小，很多 worker 同时在 poll。但负载均衡被破坏了
（skew-bench，同样的 driver 数对 worker 数）：一个空闲 worker 阻塞在某个 driver 的 `epoll_wait`
里，在另一个 driver 的常驻 worker 跑长轮次时看不到那个 driver 的事件，要等 10 ms 的 watch 超时。
12 个连接、流水线深度 4、每个请求 50 µs 的那组，吞吐降了 9%；16 个连接、其中一个每请求 50 ms
的那组，降了 19%。

## 决定

1. **hub。** driver 模式下有多个 driver 时，worker 池多一个 epoll 实例（macOS 上是 kqueue），叫 hub。
   每个 driver 的描述符以边沿触发、只读的方式注册在其中（`EPOLLET`、`EV_CLEAR`；epoll 描述符在有
   事件时可读）。空闲 worker 在 hub 上等待，而不是在某一个 driver 上。一个 driver 有了事件，就唤醒
   一个等待者（epoll 对等待线程是互斥唤醒），由它以非阻塞方式 poll 这个 driver。等待者的数量不设
   上限；只有一个 driver 时，仍走原来 park 的路径和它的 10 ms watch。
2. **driver 忙时不丢事件。** 等待者发现 driver 正被另一个 worker 持有时，先做标记
   （`Driver::pending`），再试一次；持有者放锁后如果看到标记，会再 poll 一次。持有者的
   `epoll_wait` 返回之后才到的边沿，会唤醒另一个等待者。
3. **定时器。** 同一组的 driver 共用一个时钟。每个 driver 在每次 poll 结束时发布自己循环里最早的
   截止时间（连接超时、accept 退避、排空的节拍），另外照旧发布连接表里最早的截止时间。hub 的等待者
   最多等到其中最早的那个时刻。这期间如果有更早的定时器被设上，就通过 driver 的 eventfd 唤醒那个
   driver，driver 在 hub 里变得可读，于是唤醒一个等待者。等待超时后，等待者 poll 所有截止时间已到的
   driver。
4. **排队的任务。** 所有空闲 worker 都在 hub 上等待时，另一个线程排进来的任务通过 hub 自己的 waker
   唤醒其中一个（边沿触发，每次唤醒一个），和以前唤醒阻塞在 driver 上的 worker 一样。一次 poll
   之后，`after_poll` 为这次排进来的、第一个之后的每个任务唤醒一个 hub 等待者（第一个由 poll 的
   worker 自己跑），和以前唤醒 park 的 worker 一样。不这样做的话，一次 poll 收集到的 140 个连接
   都留在一个队列里，其他 worker 却睡在 hub 里，背景里说的那个稳定状态又会出现（下面 A/B 的一轮
   里 latency-1m 平均延迟 0.95 ms）。和 park 的 worker 不同，其他 worker 忙时也不为第一个任务唤醒
   hub 等待者：driver 的下一批事件自己就会唤醒一个（为它唤醒会让 latency-10k 每请求多花 0.6 µs）。
   判断其他 worker 是否空闲时，把等待事件的 worker 也算作空闲，不只数 park 的（只数 park 的会为
   每次 poll 的第一个任务都唤醒一个 worker，2 个和 4 个 driver 时 latency-10k 的每请求 CPU 因此
   翻倍）。
5. **忙碌时 poll driver。** 忙碌的 worker 每 `POLL_INTERVAL / driver 数` 轮（61 / 2 = 30）轮流 poll
   一个 driver，这样每个 driver 被 poll 的频率和原来只有一个 driver 时一样。
6. **默认两个 driver**（driver 模式下 `WorkStealingConfig::pollers` 为 0 时：两个；只有一个 worker
   时一个）。这是维护者根据下面的测量结果做的选择（“hub默认用2个驱动”）。hub 配不同 driver 数，
   对比一个 driver：

   | | 1 | hub，2 | hub，4 | hub，8 |
   |---|---:|---:|---:|---:|
   | latency-1m 平均延迟 | 1.32 ms | 0.25 ms | 0.15 ms | 0.19 ms |
   | latency-1m p99 | 12.7 ms | 2.9 ms | 2.3 ms | 2.5 ms |
   | latency-1m 每请求 CPU | 7.28 µs | 7.87 µs | 7.99 µs | 7.99 µs |
   | baseline req/s | 1.062M | 1.059M | 1.042M | 1.036M |
   | skew-bench 吞吐，相对 1 个 driver | 1 | 1.002–1.043 | 1.001–1.042 | 0.992–1.041 |
   | skew-bench 跑满时 p99，相对 1 个 driver | 1 | 1.02–1.22 | 1.10–1.37 | 1.08–1.59 |

   （gpu51，2026-12-02 的 HttpArena 条目，8 个 worker，2 轮。2 个和 4 个 driver 的 latency-10k
   每请求 CPU 是在第 4 条改动之前测的，最终数字见下面的 A/B。）

   跑满时，driver 越多，p50 越低，p99 越高。忙碌 worker poll 一个 driver 时，会先服务这个 driver 上
   的连接，再轮到另一个 driver 上更早就绪的连接，服务顺序于是偏离到达顺序，driver 越多偏得越多。
   两个 driver 时，这个偏离和 baseline 都最接近一个 driver，同时又能避开背景里说的那个稳定状态：
   两个 driver 重复跑三次 latency-1m，都在 0.19–0.28 ms。在第 4 条唤醒 hub 等待者之前，两个
   driver 的八次运行里有两次掉回了约 0.7–1.0 ms；加上之后，六次都在 0.16–0.36 ms（见下）。如果
   再出现，下一个选择是四个 driver。
7. **停止。** 停下的 worker 离开前再唤醒一次 hub：epoll 每次唤醒只叫醒一个等待者，停止时只唤醒
   一次，其余 worker 就一直睡在 hub 里，`Engine::wait` 永远不返回（kqueue 会唤醒全部等待者，所以
   macOS 上没有暴露）。
8. **akio-sys** 新增：
   - `Poller::share`：同一个实例的另一个句柄，带自己的事件缓冲区，多个线程可以在同一个实例上等待；
   - `Poller::as_raw_fd`；
   - `Poller::add_edge_read`：注册只会可读的描述符（比如另一个 poller 或一个 waker），边沿触发；
   - `Waker::new_edge`。

## 与 main 的同轮 A/B

gpu51，2026-12-02 的 HttpArena 条目，8 个 worker，每组在一个独占窗口里跑。

最终代码对比 main，以及对比为一次 poll 排进来的每个任务都唤醒一个 hub 等待者的变体（3 轮，
轮换顺序；每请求 CPU 取自 cgroup 的精确 CPU 时间）：

| | main | 每个任务都唤醒 | **最终**（第一个之后） |
|---|---:|---:|---:|
| latency-1m 平均延迟 | 0.78–1.04 ms | 0.17–0.26 ms | **0.16–0.36 ms** |
| latency-1m p99 | 4.4–9.9 ms | 1.7–2.4 ms | **2.2–3.4 ms** |
| latency-1m 每请求 CPU | 7.29–7.32 µs | 7.96–7.98 µs | **7.95–7.98 µs** |
| latency-10k 每请求 CPU | 9.09–9.23 µs | 10.76–10.78 µs | **10.21–10.47 µs** |
| latency-10k p99 | 51–55 µs | 59–61 µs | **58–59 µs** |
| baseline req/s（1 轮） | 1.064M | 1.063M | **1.061M** |

skew-bench，最终代码，2 个 driver 对比 1 个（8 个 worker，2 轮）：

| 用例（连接数、深度、µs、重连接数、重 µs） | 吞吐 | p50 | p99 |
|---|---:|---:|---:|
| 64, 2, 20, 4, 500 | 1.001 | 568 → 548 µs | 1514 → 1534 µs |
| 12, 4, 50, 0, 0 | 1.003 | 318 → 316 µs | 390 → 426 µs |
| 64, 1, 10, 2, 2000 | 1.039 | 178 → 168 µs | 290 → 338 µs |
| 256, 1, 10, 4, 200 | 1.029 | 664 → 575 µs | 1157 → 1422 µs |
| 64, 1, 10, 2, 20000 | 1.041 | 184 → 172 µs | 290 → 324 µs |
| 16, 1, 10, 1, 50000 | 1.033 | 38 → 37 µs | 50 → 52 µs |

除 HTTP/3 外的全部 HttpArena 项目，main 对比加上第 4 条唤醒 hub 等待者之前的 hub（2 轮，轮换
顺序；req/s，两轮平均）：

| 项目 | 连接数 | main | hub | |
|---|---:|---:|---:|---:|
| baseline | 4096 | 1.066M | 1.058M | −0.7% |
| pipelined | 4096 | 7.85M | 7.83M | −0.2% |
| limited-conn | 4096 | 849k | 853k | +0.5% |
| async | 32000 | 705k | 690k | −2.1% |
| json-comp | 4096 / 16384 | 335k / 321k | 325k / 315k | −2.8% / −1.7% |
| json-tls | 4096 | 445k | 440k | −1.1% |
| static-tls | 1024 | 332k | 327k | −1.5% |
| 8gbit | 512 | 49.5k | 49.5k | 0 |
| baseline-h2 | 256 / 1024 | 6.64M / 6.41M | 6.63M / 6.44M | −0.2% / +0.4% |
| static-h2 | 256 / 1024 | 778k / 776k | 782k / 770k | +0.4% / −0.7% |
| baseline-h2c | 256 / 1024 / 4096 | 7.05M / 6.83M / 6.26M | 7.05M / 6.83M / 6.22M | 0 / 0 / −0.6% |
| json-h2c | 1024 / 4096 | 1.96M / 1.94M | 1.97M / 1.93M | +0.5% / −0.5% |
| unary-grpc | 256 / 1024 | 3.16M / 3.04M | 3.15M / 3.04M | −0.3% / +0.2% |
| unary-grpc-tls | 256 / 1024 | 3.06M / 2.90M | 3.06M / 2.89M | 0 / −0.4% |
| echo-ws | 512 / 4096 / 16384 | 1.13M / 1.22M / 1.02M | 1.24M / 1.20M / 0.99M | +9.9% / −0.8% / −3.7% |
| echo-ws-pipeline | 512 / 4096 / 16384 | 16.2M / 17.5M / 14.9M | 18.1M / 17.4M / 14.6M | +11.7% / −0.7% / −2.0% |
| echo-ws-limited | 512 / 4096 | 819k / 831k | 841k / 822k | +2.7% / −1.1% |

这次运行里 hub 的 latency-1m 平均延迟一轮 0.26 ms、另一轮 0.95 ms（main 是 2.80 和 0.90 ms），
后者就是第 4 条的唤醒消除掉的那种回落。4096 及更多连接时，多数项目的 p99 降了（echo-ws 16384
连接：45.5 → 25.6 ms；latency-1m：20.7 → 3.9 ms）。事件循环本 ADR 没有改动，作为对照测了：
baseline −1.0%，pipelined +0.3%，latency-10k 每请求 9.30 → 9.21 µs。

## 影响

- 工作窃取在 latency-1m 上的平均延迟和 p99 降到事件循环的水平。代价是每请求 CPU 上升：每秒 100
  万请求时约 9%，每秒 1 万请求时约 13%（9.16 → 10.37 µs）。从 hub 唤醒一次比在 driver 里唤醒
  多一次 `epoll_wait`：先是 hub 的，然后是 driver 的。
- 负载倾斜、跑满时：吞吐持平或最多高 4%，p50 更低，p99 最多高 23%（两个 driver）。
- 设置了 `WorkStealingConfig::pollers` 的应用保持自己的数量；多于一个时由 hub 服务。`pollers: 1`
  就是本 ADR 之前的行为。
- 专用 poller（`AKIO_WORK_STEALING_POLLERS=dedicated`）不变。
- trace（`AKIO_WORK_STEALING_TRACE=1`）多输出两行：排队等待的总时间、阻塞 poll 和两次 poll 之间
  的间隔；以及每次 poll 时的积压、steal，和 worker 在自旋、park、等待事件上花的时间。
- 没有在超过 8 个 worker 的机器上测过。worker 多得多时，每次 poll 的批量会随请求速率变大；这样的
  机器可以调大 `pollers`。
- 测试：
  - 新增 `hub_waiters_serve_every_driver_and_its_timers`：所有 worker 都在 hub 里空闲时，两个 driver
    上的数据都会被读到，空闲超时也会触发。去掉 hub 的截止时间，这个测试就会失败。
  - 新增 `hub_waiters_all_stop`：8 个 worker 都在 hub 里空闲时，shutdown 能返回。Linux 上去掉
    第 7 条，这个测试就会失败。
  - 现有的 `one_worker_polls_every_driver` 现在也经过 hub。
