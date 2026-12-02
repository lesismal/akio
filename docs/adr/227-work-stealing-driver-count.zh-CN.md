# ADR-227：工作窃取：driver 数量可配置，默认值由 worker 数推出

[English](227-work-stealing-driver-count.md) | 简体中文

状态：已采纳（2026-12-02）。ADR-226 的后续，来自维护者的要求（“把 akio 的驱动数量也做成可配置、默认值根据系统CPU数量等规格进行计算”）。

## 背景

ADR-226 让 driver 模式下的工作窃取默认有两个 driver，空闲 worker 在它们之上的 hub 里等待；只有一个
worker 时一个。这个数量是在 gpu51 上 8 个 worker 时选定的，在任何机器上都一样。
`WorkStealingConfig::pollers` 已经可以设置它，但没有环境变量，而且可以超过 worker 数。比 worker
多出来的 driver 只在忙碌 worker 的固定间隔上被 poll，同时由 hub 服务，这样的数量只有开销没有好处。

## 决定

1. **设置。** 设置项仍是 `WorkStealingConfig::pollers`（akio 和 akio-epoll）。它为 0（默认）时，
   如果 `AKIO_WORK_STEALING_DRIVERS` 是正数就用它，否则用下面的默认值。数量限制在 1 到 worker 数
   之间。一个 driver 时不用 hub，和 ADR-226 之前一样。专用 poller
   （`AKIO_WORK_STEALING_POLLERS=dedicated`）保留自己的默认值。
2. **默认：每四个 worker 一个 driver，至少一个，最多八个**（`clamp(workers / 4, 1, 8)`）。worker 数
   默认是进程可用的 CPU 数：`available_parallelism`，它会考虑 CPU 亲和性，在 Linux 上还会考虑
   cgroup 的 CPU 限额。所以一台 64 CPU 的机器上限制为 4 个 CPU 的容器，得到 4 个 worker、1 个
   driver。8 个 worker 时规则给出 2，也就是维护者在 ADR-226 里的选择。

   | 进程可用的 CPU 数（= worker 数） | 1 | 2 | 4 | 8 | 12 | 16 | 32 | 64 | 128 |
   |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
   | driver 数 | 1 | 1 | 1 | 2 | 3 | 4 | 8 | 8 | 8 |

   NUMA 不是输入。gpu51 只有一个节点，在那里什么都测不出来；而且一个 driver 服务的是来 poll 它的
   任何 worker。
3. **来自扫测。** gpu51（Ryzen 7 7800X3D，8 核 16 线程，一个 NUMA 节点）上跑 HttpArena 条目，服务端
   用 `taskset` 限制在 2、4 或 8 个 CPU 上，于是默认 worker 数就是这个数。每个 worker 数分别配 1、
   2、4、8 个 driver（不超过 worker 数），在一个独占窗口里跑 2 轮，轮换顺序。skew-bench 在服务端
   的 8 个 CPU 上跑 2、4、8、16 个 worker。表中是两轮的平均；每请求 CPU 取自 cgroup 的精确 CPU 时间：

   | worker | driver | latency-1m 平均 | latency-1m p99 | latency-10k 每请求 CPU | baseline req/s | skew-bench 吞吐（对比 1 个 driver） | skew-bench p99（对比 1 个 driver） |
   |---:|---:|---:|---:|---:|---:|---:|---:|
   | 2 | **1** | 6.32 s * | 12.5 s * | **8.92 µs** | **362k** | 1 | 1 |
   | 2 | 2 | 6.34 s * | 12.5 s * | 9.76 µs | 360k | 0.969–1.035 | 0.99–1.10 |
   | 4 | **1** | 2.68 s * | 5.32 s * | **9.16 µs** | **724k** | 1 | 1 |
   | 4 | 2 | 2.76 s * | 5.43 s * | 10.39 µs | 715k | 0.999–1.021 | 1.08–1.23 |
   | 4 | 4 | 2.73 s * | 5.38 s * | 10.38 µs | 712k | 0.998–1.034 | 1.14–1.79 |
   | 8 | 1 | 1.04 ms | 7.9 ms | **9.31 µs** | **1.072M** | 1 | 1 |
   | 8 | **2** | **0.16 ms** | **2.0 ms** | 10.45 µs | 1.066M | 1.002–1.044 | 1.01–1.22 |
   | 8 | 4 | 0.16 ms | 2.3 ms | 10.52 µs | 1.040M | 1.001–1.042 | 1.09–1.38 |
   | 8 | 8 | 0.19 ms | 2.8 ms | 10.58 µs | 1.035M | 0.986–1.040 | 1.07–1.61 |
   | 16 † | 1 | | | | | 1 | 1 |
   | 16 † | 2 | | | | | 0.988–1.095 | 0.77–2.62 |
   | 16 † | **4** | | | | | 0.986–1.098 | 0.93–2.74 |
   | 16 † | 8 | | | | | 0.953–1.091 | 1.02–2.81 |

   \* 跑满：2 个和 4 个 worker 只能处理 latency-1m 每秒 100 万请求中的约 36.5 万和 73 万。延迟是
   积压造成的，各 driver 数都一样。
   † 超订：16 个 worker 跑在服务端的 8 个 CPU 上，只测了 skew-bench。在 gpu51 上，HttpArena 的服务端
   要拿到超过 8 个 CPU，就得和压测器共用。

   - **4 个 worker 及以下：一个 driver。** latency-10k 下最省（每请求少 0.8–1.2 µs），`baseline`
     最快，skew-bench 的 p99 最低：4 个 worker 时，2 个 driver 是 1.08–1.23 倍，4 个最高到 1.79 倍。
     2 个和 4 个 worker 时 latency-1m 不管几个 driver 都跑满，所以 ADR-226 说的那个稳定状态（没跑满
     时却没人消化的积压）没有出现；它需要的 worker 比请求速率能占满的多。
   - **8 个 worker：两个。** 一个 driver 会掉进 ADR-226 的那个稳定状态（latency-1m 1.04 ms）。四个和
     八个 driver 的延迟不比两个好，却让 `baseline` 降了 2.4% 和 2.9%，skew-bench 的 p99 最高到 1.38 倍
     和 1.61 倍。
   - **16 个 worker：** 2 到 8 个 driver 让 skew-bench 吞吐最多高 9.8%，p99 的比值是超订带来的噪声
     （0.77–2.81 倍）。规则给出的 4，保持了实测里占优的“每个 driver 四个 worker”。
   - **超过 16 个没有测过。** 上限 8 限制了 hub 的扇入，也限制了忙碌 worker 轮流 poll 的频率
     （`POLL_INTERVAL / driver 数`；61 / 8 = 7 轮）。更大的机器可以设置 `pollers` 或
     `AKIO_WORK_STEALING_DRIVERS`。

## 影响

- 8 个 worker 时（gpu51 上的 HttpArena 条目）没有变化：2 个 driver，和 ADR-226 一样。扫测里 8 个
  worker 的几行，就是这次合入的代码测出来的。
- 2 到 7 个 worker 时默认从 2 个 driver 变成 1 个：按扫测的同轮数据，每秒 1 万请求时每请求 CPU 少
  约 9–12%，负载倾斜、跑满时 p99 更低。
- 12 个 worker 及以上，默认值超过 2（12 个时 3，16 个时 4，32 个起 8）。这是从 8 个 worker 和
  16 个 worker 的 skew-bench 推出来的，没有在更大的机器上测过。
- 应用设置的 `pollers` 超过 worker 数时，现在会被限制为 worker 数。测试
  `one_worker_polls_every_driver`（2 个 driver，1 个 worker）改成了
  `dials_on_every_driver_are_served`（2 个 driver，2 个 worker）。
- 新增测试 `drivers_are_clamped_to_the_workers`，检查数量限制和规则给出的值。
