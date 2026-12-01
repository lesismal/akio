# HttpArena 复测：ADR-215–223 之后（2026-12-02，gpu51）

- akio：`main` 的 37580848，在 [12-01](../httparena-2026-12-01/report.md)（bcb4ce21）之后合入了：
  - ADR-215：HTTP/1.1 用户态路径。
  - ADR-216：事件循环在一批事件中途触发到期定时器。
  - ADR-217：io_uring 上的大块输出直接从循环写出。
  - ADR-219：accept 路径。
  - ADR-220：Linux 上事件循环默认用 io_uring。
  - ADR-221：JSON writer。
  - ADR-222：akio-crypto，HttpArena 用不到。
  - ADR-223：编码直接写进发送队列。

  和前两次一样，同一个条目程序构建两个镜像：`akio-steal`（`AKIO_DEFAULT_SCHEDULING=work-stealing`）和
  `akio-evloop`（`event-loops`）。
- **条目本身也改了三处**，所以下面的变化有一部分来自条目，不全是库的功劳：
  1. **akio-evloop 去掉了 epoll 固定，改用库的默认后端。** 37580848 上的默认后端是 io_uring（ADR-220），所以这次
     **akio-evloop 跑的是 io_uring**，akio-steal 照旧跑 epoll，因为 WorkStealing 只支持 epoll。12-01 的
     akio-evloop 跑的是 epoll。条目还加了 `AKIO_BACKEND=uring|epoll` 环境变量，可以显式选后端，这次两个镜像都没设。
  2. **打开了 `HttpConfig::encode_into_send_queue`**（ADR-223，库里默认关闭）：HTTP/1 的响应直接编码进
     连接发送队列的尾部。
  3. **JSON 端点改用 `akio_http::json`**（ADR-221），不再用 serde_json 序列化（请求体仍然用 serde 解析）。
  其他和 12-01 相同：4 个 TCP listener 共用一组 I/O 线程，`MIMALLOC_ALLOW_THP=0`。
- **main 在 37580848 之后又有变化，这里的数字没有包含：**
  - **ADR-224 把默认后端改回了 epoll**，io_uring 只在显式选择时使用。用现在的 main 构建这个条目，
    akio-evloop 会跑 epoll；要复现这次的数字，需要设 `AKIO_BACKEND=uring`，或者在 listener 上写
    `.backend(Backend::IoUring(..))`。
  - **ADR-225（HTTP/1 头部解析用 SSE2/AVX2）合入时间晚于这次复测用的提交**，不在这些数字里。
- 对照和方法都和 12-01 相同：
  - 对照框架：aegon、viltrum、ntex、dusty、actix、fib，都是 standard 配置。
  - CPU 绑定：服务端 cpuset `0-3,8-11`，压测器 `4-7,12-15`。
  - 测法：`benchmark.sh` 每项跑 3 次取最好的一次，一共 **3 轮**，每轮框架顺序轮转，每轮单独占一个 `quiet.sh run` 窗口。
  - 时间：三轮是 12-02 01:52–03:49、03:59–05:49、06:00–07:38，两轮之间空 10 分钟。
  - 打分：用 HttpArena 自己的 `gen_leaderboard_data.py`，只拿这 8 个条目做场地。分数是相对场内最好成绩的，
    akio 某一项变好以后，其他框架这一项的分会跟着降（见第 1 节 h2 那一列）。
- 第 3 轮 dusty 没有跑成。它的镜像缓存失效需要重建，下载 Zig 时连接断了（`curl: (56) unexpected eof`），
  docker build 失败。之后在单独的 `quiet.sh run` 窗口里补跑了第 3 轮 dusty（`tools/dusty-r3.sh`），失败的日志保留为
  `r3_dusty-buildfail.log`。
- `tune.sh` 照旧设了跑测参数。跑完已按 `/etc/sysctl.d` 改回：rmem/wmem_max 16777216，somaxconn 32768，
  syn_backlog 32768，netdev_max_backlog 250000，reserved ports。

## 1. 综合分（3 轮中位数）和 12-01 对比

| 框架 | h1 | h2 | h3 | grpc | ws | 总分 | 总分对比 12-01 |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-evloop | 7832 (#1, +4.5%) | 3961 (#2, +2.1%) | 1949 (#3, -0.0%) | 1964 (#3, -0.7%) | 2949 (#2, +5.4%) | **18655** | +3.1% |
| akio-steal | 7144 (#4, -0.2%) | 3995 (#1, +3.5%) | 1945 (#4, +0.3%) | 1971 (#2, -0.2%) | 2630 (#5, +0.1%) | **17684** | +0.7% |
| aegon | 7178 (#3, -2.4%) | 2733 (#3, -9.8%) | 1967 (#2, +0.1%) | 2000 (#1, +0.1%) | 2994 (#1, +0.0%) | **16872** | -2.7% |
| viltrum | 7283 (#2, -2.8%) | 2657 (#4, -9.4%) | — | — | 2847 (#3, -0.1%) | **12787** | -3.7% |
| fib | 4964 (#8, -1.1%) | 2249 (#5, -7.0%) | 2000 (#1, +0.0%) | 1075 (#4, +0.7%) | — | **10288** | -2.1% |
| dusty | 6452 (#5, -1.6%) | — | — | — | 2788 (#4, +0.2%) | **9240** | -1.1% |
| actix | 5498 (#7, -2.0%) | 379 (#6, +2.2%) | — | — | — | **5877** | -1.7% |
| ntex | 5770 (#6, -2.3%) | — | — | — | — | **5770** | -2.3% |

括号里是名次和对 12-01 的变化。各框架订阅的项目不同，所以总分只适合同一框架前后对比。

- **akio-evloop 总分第一，比 12-01 提高 3.1%**：
  - h1 +4.5%，从第 2 升到第 1。baseline、json-comp、8gbit 是全场最好，async 只比 viltrum 低 7%。
  - ws +5.4%，排第 2，只比 aegon 低 1.5%。
  - h2 +2.1%，json-h2c +65–68%。
- **akio-steal** 的 h2 拿第 1，h1 和 ws 没有变化。h2 的提高来自 JSON writer。h1 里，json-comp（+20%）和 pipelined（+7.3%）的提高被 limited-conn、
  echo-ws-limited 等项的相对分下降抵消了；这些项的吞吐只有 ±2.6% 的波动。
- **对照框架的 h2 普遍下降 7–10%**（aegon −9.8%、viltrum −9.4%、fib −7.0%）。它们的 h2 吞吐其实没变（见第 2 节
  “对照”一列，中位数变化在 ±1% 以内）。原因是 json-h2c 的场内最好成绩被 akio 提高了 68%，其他框架这一项的得分
  就按比例降了。h1 −2% 左右也是同样的原因（json-comp、baseline）。

## 2. 各项的变化（akio，3 轮中位数，12-02 对比 12-01）

完整的表在 `delta.md`。下面只列有变化的项，并标出变化来自哪里：

| 测试 | steal | evloop | 来源 |
|---|---:|---:|---|
| json-h2c 1024c / 4096c | **+69.9% / +67.4%** | **+67.5% / +64.7%** | 条目改用 `akio_http::json`（ADR-221）。和 ADR-221 自己的 A/B（1.70×/1.67×）一致 |
| json-comp 4096c / 16384c | +21.3% / +20.3% | +27.0% / +24.6% | 同上（ADR-221 A/B：1.21×/1.20×）。evloop 多出来的 5% 来自 io_uring |
| pipelined 4096c | +7.3% | **+14.6%** | ADR-223（条目打开）和 ADR-215；evloop 还有 io_uring |
| baseline 4096c | −0.1% | **+14.3%** | io_uring（ADR-220 测到 1.13×）。steal 没变，说明 ADR-215 在 baseline 上的收益很小 |
| async 32000c | +1.1% | **+34.7%** | io_uring（ADR-220：1.23–1.35×）和 ADR-216 |
| echo-ws 各连接数 | +0.2–1.8% | +5.2–11.6% | io_uring 和 ADR-217（ADR-220：1.06–1.12×） |
| echo-ws-pipeline 各连接数 | −0.4–+1.4% | +7.2–11.1% | 同上 |
| latency-1m（CPU/请求，平均延迟） | −1.5%，1565→1084 µs | −5.5%，186→162 µs | steal 的库代码没改，平均延迟本来就在 0.8–1.6 ms 之间波动（见第 3 节） |
| latency-10k（CPU/请求） | −0.2% | **+5.4%**（9.31→9.81 µs） | io_uring 在低负载下每个请求多花一点 CPU |
| 8gbit（CPU/请求） | +1.1% | +0.2% | — |
| static-h2 256c | −1.1% | −3.9% | 两轮之间 static-h2 本来就有 ±3% 的波动 |
| H/2、H/3、gRPC 其他项 | ±0.7% | −0.3 到 −1.0% | 没有变化 |

“对照”一列是另外 6 个框架同一项变化的中位数，都在 −0.6% 到 +1.1% 之间，说明两次的机器状态一致。

**内存：akio-evloop 每一项都多了约 35 MiB**（例如 baseline 43→82 MiB，echo-ws 512c 11→47 MiB，
latency-10k 13→48 MiB），akio-steal 不变。只有 evloop 换了后端，增量又是固定的、和连接数无关，
所以应该来自 io_uring 的 ring 和缓冲区（8 个循环，平均每个约 4–5 MiB），而不是条目里的其他改动。
现在的 main 默认是 epoll（ADR-224），不显式选 io_uring 就不会有这部分开销。

## 3. 和对手比：强项和弱项

下表列出每一项的场内最好成绩，以及 akio 两种调度方式和 aegon 相对最好成绩的比例。吞吐项是 req/s 之比；
定额项（latency-*、8gbit）是“最好的 CPU/请求”除以自己的 CPU/请求，所以 1.000 就是最省 CPU 的那个。
CPU 是 docker stats 的平均值（800% 等于 8 个服务端 CPU 全满），Mem 是峰值，单位 MiB。

| 测试 | 最好 | evloop | steal | aegon | CPU% evloop / steal / aegon | Mem evloop / steal / aegon / 全场最低 |
|---|---|---:|---:|---:|---:|---:|
| 8gbit 512c | akio-evloop 17.59 µs/req | **1.000** | 0.884 | 0.846 | 87 / 98 / 107 | 127 / 28 / 112 / 23 |
| async 32000c | viltrum 877k | 0.927 | 0.803 | 0.710 | 772 / 812 / 809 | 327 / 305 / 946 / 224 |
| baseline 4096c | akio-evloop 1.26M | **1.000** | 0.834 | 0.973 | 810 / 841 / 811 | 82 / 46 / 137 / 39 |
| baseline-h2 256c | akio-evloop 6.67M | **1.000** | 1.000 | 0.718 | 653 / 707 / 807 | 49 / 15 / 310 / 15 |
| baseline-h2 1024c | akio-evloop 6.42M | **1.000** | 1.000 | 0.647 | 635 / 670 / 805 | 75 / 37 / 1229 / 37 |
| baseline-h2c 256c | akio-steal 7.07M | 0.994 | **1.000** | 0.724 | 697 / 727 / 810 | 46 / 10 / 298 / 10 |
| baseline-h2c 1024c | akio-evloop 6.85M | **1.000** | 0.999 | 0.655 | 681 / 686 / 774 | 58 / 21 / 1229 / 21 |
| baseline-h2c 4096c | akio-steal 6.23M | 0.998 | **1.000** | 0.682 | 586 / 634 / 763 | 101 / 66 / 4710 / 66 |
| baseline-h3 64c | fib 2.09M | 0.953 | 0.952 | 0.967 | 258 / 255 / 394 | 29 / 28 / 94 / 28 |
| echo-ws 512c | aegon 1.51M | 0.967 | 0.753 | **1.000** | 762 / 713 / 766 | 47 / 12 / 48 / 10 |
| echo-ws 4096c | aegon 1.46M | 0.966 | 0.834 | **1.000** | 795 / 774 / 799 | 85 / 49 / 198 / 39 |
| echo-ws 16384c | aegon 1.12M | 0.999 | 0.928 | **1.000** | 748 / 757 / 781 | 209 / 168 / 703 / 142 |
| echo-ws-limited 512c | dusty 865k | 0.991 | 0.940 | 0.992 | 735 / 715 / 728 | 54 / 21 / 80 / 12 |
| echo-ws-limited 4096c | viltrum 839k | 0.991 | 0.993 | 0.991 | 750 / 794 / 726 | 99 / 65 / 288 / 43 |
| echo-ws-pipeline 512c | aegon 21.64M | 0.970 | 0.749 | **1.000** | 775 / 728 / 767 | 47 / 12 / 49 / 9 |
| echo-ws-pipeline 4096c | aegon 20.60M | 0.976 | 0.847 | **1.000** | 810 / 788 / 805 | 85 / 50 / 198 / 39 |
| echo-ws-pipeline 16384c | aegon 16.18M | 0.997 | 0.924 | **1.000** | 748 / 767 / 769 | 208 / 167 / 712 / 142 |
| json-comp 4096c | akio-evloop 357k | **1.000** | 0.930 | 0.688 | 851 / 860 / 804 | 93 / 52 / 240 / 41 |
| json-comp 16384c | akio-evloop 337k | **1.000** | 0.944 | 0.697 | 802 / 876 / 807 | 227 / 118 / 810 / 82 |
| json-h2c 1024c | akio-evloop 1.97M | **1.000** | 0.998 | 0.700 | 772 / 774 / 806 | 72 / 33 / 1434 / 33 |
| json-h2c 4096c | akio-steal 1.92M | 0.999 | **1.000** | 0.672 | 778 / 770 / 812 | 122 / 93 / 5632 / 93 |
| json-tls 4096c | akio-steal 446k | 0.999 | **1.000** | 0.928 | 508 / 653 / 671 | 124 / 93 / 700 / 93 |
| latency-10k 1024c | aegon 9.00 µs/req | 0.917 | 0.959 | **1.000** | 10 / 9 / 9 | 48 / 14 / 52 / 11 |
| latency-1m 1024c | aegon 7.03 µs/req | 0.972 | 0.954 | **1.000** | 737 / 729 / 720 | 54 / 18 / 55 / 14 |
| limited-conn 4096c | viltrum 878k | 0.992 | 0.968 | 0.985 | 727 / 801 / 744 | 95 / 61 / 204 / 44 |
| pipelined 4096c | viltrum 9.29M | 0.907 | 0.825 | 0.950 | 797 / 887 / 873 | 84 / 48 / 147 / 40 |
| static-h2 256c | akio-steal 782k | 0.977 | **1.000** | 0.686 | 775 / 769 / 806 | 290 / 146 / 195 / 67 |
| static-h2 1024c | akio-steal 770k | 0.976 | **1.000** | 0.671 | 803 / 804 / 773 | 252 / 266 / 674 / 142 |
| static-h3 64c | aegon 401k | 0.995 | 0.994 | **1.000** | 565 / 561 / 745 | 229 / 224 / 86 / 86 |
| static-tls 1024c | akio-steal 332k | 0.990 | **1.000** | 0.960 | 493 / 638 / 626 | 99 / 49 / 307 / 49 |
| unary-grpc 256c | aegon 3.27M | 0.965 | 0.967 | **1.000** | 625 / 680 / 626 | 134 / 70 / 312 / 70 |
| unary-grpc 1024c | aegon 3.13M | 0.974 | 0.974 | **1.000** | 666 / 678 / 684 | 256 / 176 / 1229 / 176 |
| unary-grpc-tls 256c | aegon 3.10M | 0.988 | 0.991 | **1.000** | 617 / 672 / 616 | 126 / 57 / 315 / 57 |
| unary-grpc-tls 1024c | akio-steal 2.92M | 0.992 | **1.000** | 0.996 | 641 / 695 / 688 | 273 / 202 / 996 / 202 |

**强项**：
- **H/2 和 h2c**：baseline、static、json 各项 akio 都是第一，比 aegon 高 39–55%，内存也低得多。例如
  baseline-h2c 4096c：akio-steal 66 MiB，aegon 4.7 GiB。
- **JSON**：json-comp 和 json-h2c 是第一，比第二名（aegon）高 43–49%。
- **TLS**：json-tls 和 static-tls 吞吐和最好的持平，但 CPU 少得多：evloop 只用 493–508%，aegon 是 626–671%。
- **baseline 和 8gbit**：akio-evloop 第一（io_uring）。

**弱项**：
- **pipelined 4096c**：evloop 只有 viltrum 的 0.907，steal 只有 0.825；aegon 是 0.950。这一项不计分，但它和 baseline、limited-conn 走的是同一条 HTTP/1 路径。
- **async 32000c**：evloop 是 viltrum 的 0.927，steal 是 0.803。
- **WorkStealing 的 WS echo**：512c 只有 aegon 的 0.75，比 evloop 低 22%。WS echo 的优化（ADR-207、217）只对事件循环
  起作用，WorkStealing 在小连接数下的迁移和唤醒开销没有动。
- **latency-1m 的 WorkStealing 平均延迟**：1084 µs，evloop 是 162 µs。CPU/请求差不多（7.37 和 7.23 µs）。
  原因已经查到是单个共享 driver 的排队等待（每个请求 300–600 µs）。改成每个 worker 一个 driver 能降到 0.2 ms，
  但会破坏负载均衡（skew-bench 吞吐降 18–25%），所以没有合入。这项调查为了这次复测暂停了，结论记在共享笔记里。
- **gRPC 和 H/3**：比 aegon 低 1–3.5%，baseline-h3 比 fib 低 5%（这一项压测器已经到顶）。
- **内存**：akio-steal 在多数项上内存最低或接近最低。evloop 因为 io_uring 多了约 35 MiB（见第 2 节）。

## 4. akio 和 aegon：HTTP/1 的 baseline 和 pipelined（4096c）

| 测试 | akio-steal | akio-evloop（io_uring） | aegon | steal / aegon | evloop / aegon |
|---|---:|---:|---:|---:|---:|
| baseline 4096c | 1.05M，841%，46 MiB | **1.26M**，810%，82 MiB | 1.23M，811%，137 MiB | 0.857 | **1.028** |
| pipelined 4096c | 7.66M，887%，48 MiB | 8.43M，797%，84 MiB | **8.83M**，873%，147 MiB | 0.868 | 0.954 |

（每格依次是 req/s、CPU、内存峰值。）

- evloop 的 baseline 超过了 aegon。pipelined 还差 4.6%，但 CPU 少用 76 个百分点。
- steal 两项都比 aegon 低 13–14%，和 12-01 差不多（baseline 0.86，pipelined 0.81→0.87）。差距主要在
  连接迁移和 park/唤醒上，ADR-223 和 ADR-215 都改不到这一块。
- 这两项都还没有包含 ADR-225（头部解析）。

## 5. viltrum 第 1 轮的检查

第 1 轮 viltrum 运行期间（02:56–03:09），大约 03:02:57–03:03，akit-flakes 在锁外启动了 KDC 和 SQL Server 2022
容器（akit-krbx-*）。按它的报告，这些容器因为端口被占很快就退出了。逐项比较 viltrum 第 1 轮和第 2、3 轮的平均值：

- 27 项里有 25 项相差在 −2.7% 到 +2.2% 之间，和第 2、3 轮之间的差距（0–3.1%）是一个量级。
- **pipelined（−7.5%）和 limited-conn（−7.7%）偏低。** 但这两项是 viltrum 跑的第 2、3 个 profile，大约在
  02:57–02:59，早于容器启动的时间。另外，akio-steal 第 1 轮的 limited-conn 也偏低（0.80M，后两轮是 0.85M），
  它跑在第 1 轮的最开始。所以这更像是第 1 轮开头一段时间的噪声，和 krbx 容器关系不大。
- **中位数不受影响**：第 2、3 轮这两项几乎一样（9.29M/9.31M，0.878M/0.879M），中位数取的就是第 2 轮的值。
  所以没有单独重跑 viltrum。

## 6. 文件

- `raw/`：
  - `rows.json`：每轮、每个框架、每项的最好一次结果。
  - `results-r{1,2,3}/`、`results-median/`：HttpArena 格式的结果。
  - `composite-*.json`：每轮的综合分和中位数的综合分。
  - `points-median.json`：各 profile 的得分。
  - `tables.md`：`gen.py` 生成的全部表格（每项的吞吐、延迟、CPU、内存，以及 steal 对 evloop）。
  - `logs.tar.gz`：三轮的原始日志。
- `delta.md`：12-02 对 12-01 的完整对比，由 `tools/delta.py` 生成。
- `tools/`：
  - `build.sh`、`drive.sh`、`round.sh`、`dusty-r3.sh`。
  - `parse.py`、`composite.py`、`gen.py`、`delta.py`、`pack1202.sh`。gen.py 和 delta.py 改成了缺一轮也能算中位数。
  - 两个 Dockerfile 和条目程序 `akio-entry-main.rs`。
  - 复现：先在 gpu51 上运行 `pack1202.sh 1 2 3`（解析和打分），再运行 `gen.py OUT` 和 `delta.py OLD_RAW NEW_RAW`。
