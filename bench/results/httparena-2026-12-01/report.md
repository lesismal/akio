# HttpArena 复测：WorkStealing 优化批次（ADR-205–211）之后（2026-12-01，gpu51）

- akio：`main` 的 bcb4ce21，包含 ADR-205（readiness）、206（gzip）、207（WS echo）、208（定时器轮）、210（常驻内存）、
  211（pipelining）。和 [2026-11-30](../httparena-2026-11-30/report.md) 一样，用同一个条目程序构建两个镜像：
  `akio-steal`（`AKIO_DEFAULT_SCHEDULING=work-stealing`）和 `akio-evloop`（`event-loops`）。
- **条目配置也改了**（ADR-210），所以下面的变化里有一部分来自条目配置，不全是库代码的功劳：
  - 4 个 TCP listener 共用一组 I/O 线程（`Engine::builder().io_threads(n)`，不再给每个 listener 设 `.threads(n)`）。
    11-30 是每个 listener 各 8 个线程，EventLoops 一共 32 个事件循环，现在是 8 个。QUIC listener 仍然有自己的一组。
  - 镜像里设了 `MIMALLOC_ALLOW_THP=0`。内存下降主要来自这一项，ADR-210 有拆分。
- 对照和方法都和 11-30 相同：aegon、viltrum、ntex、dusty、actix、fib，都是 standard 配置。服务端 cpuset `0-3,8-11`，
  压测器 `4-7,12-15`。`benchmark.sh` 每项跑 3 次取最好的一次，一共 **3 轮**，每轮框架顺序轮转，每轮单独占一个
  `quiet.sh run` 窗口。三轮的时间是 11-30 22:12–00:02、00:12–02:02、02:12–04:06，两轮之间空 10 分钟，
  让排队的共享锁构建和测试先过。打分用的是 HttpArena 自己的 `gen_leaderboard_data.py`，只拿这 8 个条目做场地。
  分数是相对场内最好成绩的，所以 akio 提高之后，其他框架的分会略降，约 1%。
- 跑测时 `tune.sh` 照旧设了 `rmem/wmem_max=7500000`、somaxconn 65535 等参数。跑完已按 `/etc/sysctl.d` 改回：
  rmem/wmem_max 16777216，somaxconn 32768，syn_backlog 32768，netdev_max_backlog 250000，reserved ports。

## 1. 综合分（3 轮中位数）和 11-30 对比

| 框架 | h1 | h2 | h3 | grpc | ws | 合计 |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 7161 (+4.0%) #4 | 3861 (+0.5%) #2 | 1940 (−0.4%) #4 | 1975 (+0.2%) #3 | 2628 (+2.6%) #5 | 17565 (+2.1%) |
| akio-evloop | **7496 (+3.0%) #1** | **3879 (+0.9%) #1** | 1949 (+0.4%) #3 | 1977 (+0.5%) #2 | 2798 (+3.3%) #3 | **18099 (+2.0%)** |
| aegon | 7350 (−2.2%) #3 | 3031 #3 | 1965 #2 | **1998 #1** | **2993 #1** | 17338 |
| viltrum | 7495 (−1.2%) #2 | 2931 #4 | — | — | 2849 #2 | 13275 |
| dusty | 6559 #5 | — | — | — | 2781 #4 | 9340 |
| ntex | 5909 #6 | — | — | — | — | 5909 |
| actix | 5610 #7 | 371 #6 | — | — | — | 5981 |
| fib | 5021 #8 | 2418 #5 | **2000 #1** | 1068 #4 | — | 10507 |

三轮的分数都很稳：akio 每个族三轮的极差都在 2% 以内。每轮的数字见 `raw/tables.md`。

- **H/1.1**：EventLoops 第一（7496），领先 viltrum 1 分。11-30 时它排第三，落后 aegon。WorkStealing 7161，排第四，
  比 EventLoops 低 4.5%（11-30 时低 5.4%）。
- **WS**：两个模式都涨了约 3%（ADR-207）。aegon 仍然第一，WorkStealing 比 EventLoops 低 6.1%。
- H/2、H/3、gRPC 基本不变（±1%）：这一批没有动这些路径。

## 2. 各项的变化（akio，3 轮中位数，12-01 对比 11-30）

完整表格（包括每轮的内存变化）见 [delta.md](delta.md)。“对照”一列是其他 6 个框架同一项变化的中位数，
用来看机器本身有没有漂移：它们都在 ±1.2% 以内。

| 测试 | steal | evloop | 来源 |
|---|---:|---:|---|
| json-comp 4096c / 16384c | **+23.1% / +22.3%** | **+25.1% / +23.0%** | ADR-206；两个模式都超过了 aegon |
| pipelined 4096c | +6.8% | +6.3% | ADR-211（也可能有一部分来自共用 I/O 组） |
| echo-ws 512 / 4096 / 16384c | +3.2 / +3.5 / +2.4% | +4.8 / +4.3 / +4.8% | ADR-207 |
| echo-ws-pipeline | +1.2 / +3.7 / +2.9% | +4.6 / +4.0 / +2.4% | ADR-207 |
| baseline 4096c | +2.9% | +2.7% | ADR-211 和条目配置 |
| limited-conn 4096c | +1.9% | +1.5% | |
| json-h2c 1024 / 4096c | +0.4 / +1.2% | +2.4 / +3.7% | |
| latency-10k，每请求 CPU | **11.69 → 9.40 µs（−19.6%）** | 9.54 → 9.31 µs（−2.4%） | ADR-205；steal 和 evloop 已经持平（+1%） |
| latency-1m，每请求 CPU / 平均延迟 | 7.76 → 7.48 µs，1503 → 1565 µs | 7.79 → 7.65 µs，240 → 186 µs | steal 的平均延迟没有改善（见 ADR-205） |
| 8gbit，每请求 CPU | −2.8% | −2.1% | |
| async 32000c | −1.6% | +0.0% | ADR-208 在 HttpArena 上持平，符合预期 |
| echo-ws-limited 512c | −2.8% | −0.2% | 压测器到顶，属于噪声 |
| H/2、H/3、gRPC、TLS 各项 | ±0.7% | ±0.7% | 没有改动 |

**内存峰值**（HttpArena 的 `docker stats`）：每一项都明显下降。例如 baseline 4096c 130 → 47 MiB（steal）、132 → 43 MiB（evloop），
latency-10k 91 → 14 MiB，echo-ws 512c 87 → 12 MiB，static-h2 约 450 → 200–260 MiB。主要来自 `MIMALLOC_ALLOW_THP=0`
和共用 I/O 组，WorkStealing 读缓冲区改为第一次读时才分配也有一点贡献（ADR-210）。

## 3. WorkStealing 和 EventLoops 还差在哪

| 测试 | steal / evloop | p99 steal / evloop |
|---|---:|---:|
| baseline 4096c | 0.954 | 11.6 / 7.17 ms |
| limited-conn 4096c | 0.951 | 26.2 / 8.70 ms |
| pipelined 4096c | 0.972 | 26.4 / 9.15 ms |
| json-comp 4096c | 0.973 | 53.5 / 38.6 ms |
| echo-ws 512c | **0.866** | 0.90 / 0.76 ms |
| echo-ws-pipeline 512c | **0.861** | 0.95 / 0.84 ms |
| echo-ws-limited 512c | 0.930 | 0.97 / 0.63 ms |
| json-h2c 1024c | 0.984 | 95 / 34 ms |
| 8gbit（每请求 CPU） | 1.121 | 66 / 63 µs |
| async 32000c | **1.155** | 128 / 57 ms |
| latency-1m 平均延迟 | 1565 / 186 µs | 13.5 / 2.58 ms |

WorkStealing 仍然只在 async 上领先（+15.5%，靠分摊负载）。其余各项 p99 普遍更高，原因是连接在 worker 之间迁移，
以及 parking/唤醒的代价（见 ADR-205、207）。这次没有改 WorkStealing 的调度机制，按维护者的要求，负载均衡优先。
所以“HTTP 默认用哪种调度”这个问题（11-30 第 7 节第 1 条）仍然没有定论。

## 4. 和最好成绩的差距：EventLoops 第二批的候选

下表是 akio-evloop 在每一项上相对场内最好成绩的比例（只列 akio 不是第一的项）：

| 测试 | 最好 | evloop / 最好 | steal / 最好 | 是否计分 |
|---|---|---:|---:|---|
| async 32000c | viltrum 882k | **0.684** | 0.790 | h1 |
| pipelined 4096c | viltrum 9.31M | 0.790 | 0.768 | 不计分 |
| json-h2c 1024c | aegon 1.37M | **0.861** | 0.846 | h2 |
| echo-ws 512c | aegon 1.50M | **0.871** | 0.754 | ws |
| echo-ws-pipeline 512c | aegon 21.4M | 0.881 | 0.758 | ws |
| baseline 4096c | aegon 1.23M | **0.901** | 0.860 | h1 |
| baseline-h3 64c | fib 2.09M | 0.953 | 0.949 | h3（压测器到顶） |
| unary-grpc 256c | aegon 3.28M | 0.972 | 0.968 | grpc |

根据这张表和各 ADR 里“对 EventLoops 是否适用”的说明，第二批按收益排序：

1. **async（EventLoops）**：差距最大，计分。ADR-208 测到，事件循环每次 poll 处理 1000–2000 个就绪连接，
   每批只触发一次定时器，大约 14 ms 一次。所以 10 ms 的定时器最多会晚一整批，循环周期变长，TCP 也要多发报文
   （每请求 3.06 个段，steal 是 2.81 个）。改法：在一个大批次里每处理 *n* 个事件就检查一次到期的定时器，
   和 WorkStealing worker 在任务之间检查一样。也要看看一次 poll 的批量上限。
2. **H/1.1 小请求的路径**（baseline 0.90）：逐个请求对比 aegon 的系统调用数和用户态指令数。
   同一个改动也能惠及 limited-conn 和 pipelined（viltrum 0.79）。ADR-210 留下的一项可以一起做：
   `reactor.rs` 的读缓冲区改为第一次读时才分配。
3. **WS echo（EventLoops）**：比 aegon 低 12–13%。ADR-207 改的是两种调度共用的写路径，剩下的差距要在事件循环的读写路径里找。
4. **json-h2c**（0.86，计分）：这一项新发现差距较大，H/2 的 JSON 路径。11-30 那次没有列出来。

不建议放进第二批的：readiness（ADR-205 是 WorkStealing 自己的问题，EventLoops 的 latency-10k 本来就是 9.3 µs）；
gzip 和 pipelining（已经是共用路径，两个模式都受益了）。

## 5. 文件

- `raw/rows.json`：每轮每项一行。`raw/results-r{1,2,3,median}/`：HttpArena 格式的结果文件。
  `raw/composite-*.json`：每轮的综合分和中位数的综合分。`raw/points-median.json`：各 profile 的得分。
  `raw/tables.md`：用 `gen.py` 生成的全部表格（每项的吞吐、延迟、CPU、内存，以及 steal 对 evloop）。
  `raw/logs.tar.gz`：3 轮的 benchmark.sh 日志和 `env.txt`。
- `delta.md`：12-01 对 11-30 的完整对比，由 `tools/delta.py` 生成。
- `tools/`：`build.sh`、`round.sh`、`drive.sh`（3 轮，每轮一个 quiet.sh 窗口，同一时间只有一个排队者，两轮之间空 10 分钟）、
  `parse.py`、`composite.py`、`gen.py`、`delta.py`、两个 Dockerfile 和条目程序 `akio-entry-main.rs`。
  复现方法和 11-30 相同：先运行 `parse.py OUT logs...`，再在 HttpArena 的 `scripts/` 目录里对每个 results 目录运行 `composite.py`，
  把 `results-median/points.json` 复制为 `points-median.json`，然后运行 `gen.py OUT`、`delta.py OLD_RAW NEW_RAW`。
