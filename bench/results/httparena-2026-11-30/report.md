# HttpArena 对比：akio（WorkStealing / EventLoops）vs aegon、viltrum、ntex、dusty、actix、fib（2026-11-30，gpu51）

- akio：`origin/main` 4eedcbd6，同一个 HttpArena 条目程序（Router + akio-http/akio-h3/akio-grpc/akio-ws，
  mimalloc，epoll），构建成两个镜像，作为两个独立条目测：
  - `akio-steal`：`AKIO_DEFAULT_SCHEDULING=work-stealing`（ADR-104 的 worker 池 + 工作窃取，2026-11-27 起是默认值）；
  - `akio-evloop`：`AKIO_DEFAULT_SCHEDULING=event-loops`（每 CPU 一个事件循环，SO_REUSEPORT）。
  这个变量只影响 TCP listener；QUIC（UDP）listener 在两个模式下都是事件循环。
- 对照：gpu51 上 HttpArena（lesismal fork，`/root/arena/lesismal`）里现成的 `aegon`、`viltrum`、`ntex`、`dusty`、`actix`、`fib`
  条目，都用 standard 配置，不是 `-tuned` 变体。
- 方法沿用 `lbench.sh`：服务端容器 cpuset `0-3,8-11`（4 核 8 线程），压测器在 docker 里跑在 `4-7,12-15`，8 个压测线程；
  `benchmark.sh <fw> <所有 profile>` 每个（profile, 连接数）跑 3 次取最好的一次（固定速率的 profile 按 HttpArena 的打分选最好的一次）；
  **3 轮**，每轮框架顺序轮转，每轮单独在 `/root/akio-bench/quiet.sh run` 下独占主机（`/root/bench.lock`），时间是 00:21–05:53。
  表里的数是 3 轮的中位数，`±` 是 3 轮极差的一半。
- 打分：直接调用 HttpArena 自己的 `gen_leaderboard_data.py`（`badge_composite` / `latency_score`），把这 8 个条目当成整个场地。
  每个计分 profile 0–1000 分，按族（H/1.1、H/2、H/3、gRPC、WebSocket）分别求和。注意：分数是**相对这 8 个条目**归一化的，
  不是官方榜单上的分。`pipelined` 和 `static-tls` 在 HttpArena 规则里对框架只作参考、不计分，所以下表的 h1 分不含这两项。
- CPU、内存用的是 HttpArena 自己的采样（`scripts/lib/stats.sh`：压测期间约 2 Hz 跑 `docker stats`，
  取最好那次的 **平均 CPU%** 和 **内存峰值**）。固定速率 profile 另有从 cgroup 读出的精确每请求 CPU 微秒。
  HttpArena 不提供内存平均值，本报告也就不报。
- 环境（每轮开始时记录，见 `raw/logs.tar.gz` 里的 `r*/env.txt`）：Linux 7.0.0-42-generic，AMD Ryzen 7 7800X3D（8 核 16 线程），
  跑测期间 governor 为 performance（由 `tune.sh` 设置；平时是 powersave，结束后已恢复）；`net.core.rmem_max/wmem_max = 7500000`
  （同样由 `tune.sh` 设置，跑前是 16777216，结束后已按 `/etc/sysctl.d` 恢复，somaxconn 等其余几项也一样），
  `tcp_rmem = tcp_wmem = 4096 262144 16777216`，`tcp_mem = 131072 262144 524288`，跑测时 somaxconn 65535。
  回环 TCP 自动调优会把缓冲区一直涨到 `tcp_wmem` 上限 16 MiB（今天其他会话发现的，主机 sysctl 没有为此做改动）。
  `tune.sh` 还会把 `lo` 的 MTU 设成 1500；跑前是多少不知道，所以没有改回。
- 没跑的 profile：`connections-1m`、`connections-1m-tls`、`connections-5m`（只有部分框架订阅，而且耗时、占内存，
  会挤掉主机上的其他会话），以及 `async-db`、`fortunes`（akio 条目没有订阅；需要 Postgres）。

## 1. 综合分（HttpArena 计分，3 轮中位数；括号里是名次，小字是三轮各自的分）

| 框架 | H/1.1 | H/2 | H/3 | gRPC | WebSocket |
|---|---:|---:|---:|---:|---:|
| akio-evloop | **7279** (#3) <sub>7279/7229/7283</sub> | **3843** (#1) <sub>3846/3838/3843</sub> | 1940 (#4) <sub>1938/1947/1940</sub> | 1967 (#2) <sub>1967/1967/1976</sub> | 2709 (#4) <sub>2716/2709/2697</sub> |
| akio-steal | 6887 (#4) <sub>6887/6914/6885</sub> | 3841 (#2) <sub>3841/3843/3799</sub> | 1947 (#3) <sub>1950/1947/1938</sub> | 1970 (#3) <sub>1970/1968/1970</sub> | 2560 (#5) <sub>2583/2560/2555</sub> |
| aegon (C++，io_uring) | 7518 (#2) | 3035 (#3) | 1961 (#2) | **2000** (#1) | **2992** (#1) |
| viltrum (V，epoll) | **7587** (#1) | 2924 (#4) | — | — | 2848 (#2) |
| dusty (Zig，zio) | 6646 (#5) | — | — | — | 2782 (#3) |
| ntex (Rust) | 5999 (#6) | — | — | — | — |
| actix (Rust) | 5666 (#7) | 380 (#6) | — | — | — |
| fib (Go) | 5095 (#8) | 2410 (#5) | **1994** (#1) | 1072 (#4) | — |

满分：H/1.1 8000（8 个计分 profile）、H/2 6000、H/3 2000、gRPC 2000、WS 3000。“—” 表示该框架没有订阅这一族的任何 profile。
各族满分不同，不能跨族相加；三轮之间的分差都在 ±1% 以内，名次在三轮里都一样。

**H/1.1 这一族的 8 个计分 profile 七个框架都订阅了，是完全同场的比较**：viltrum ≈ aegon > akio-evloop（落后 aegon 3.2%）
> akio-steal（再落后 5.4%）> dusty > ntex > actix > fib。

各计分 profile 的得分（0–1000）：这张表是把 3 轮的中位数结果代入 HttpArena 打分得到的，所以各列加起来和上表
（每轮分别打分再取中位数）会差几分，例如 akio-evloop 是 7270，上表是 7279。

| profile | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 828 | 870 | **1000** | 965 | 833 | 894 | 737 | 771 |
| limited-conn | 926 | 978 | 980 | **1000** | 926 | 976 | 834 | 895 |
| async | 803 | 684 | 711 | **1000** | 632 | 781 | 544 | 595 |
| latency-10k | 879 | 963 | **1000** | 963 | 872 | 851 | 910 | 709 |
| latency-1m | 625 | 853 | **1000** | 939 | 440 | 920 | 439 | 411 |
| json-comp | 909 | 922 | **1000** | 945 | 736 | 613 | 569 | 458 |
| json-tls | **1000** | 999 | 932 | 942 | 773 | 733 | 882 | 761 |
| 8gbit | 930 | **1000** | 896 | 852 | 763 | 884 | 757 | 490 |
| baseline-h2 | 996 | **1000** | 680 | 771 | — | — | 198 | 572 |
| static-h2 | 994 | **1000** | 668 | 500 | — | — | 182 | 727 |
| baseline-h2c | 996 | **1000** | 689 | 772 | — | — | — | 559 |
| json-h2c | 847 | 842 | **1000** | 884 | — | — | — | 549 |
| baseline-h3 | 950 | 948 | 961 | — | — | — | — | **1000** |
| static-h3 | 992 | 990 | **1000** | — | — | — | — | 993 |
| unary-grpc | 970 | 971 | **1000** | — | — | — | — | 532 |
| unary-grpc-tls | 999 | 999 | **1000** | — | — | — | — | 545 |
| echo-ws | 799 | 853 | **1000** | 918 | — | 909 | — | — |
| echo-ws-pipeline | 809 | 862 | **1000** | 932 | — | 881 | — | — |
| echo-ws-limited | 959 | 995 | 992 | **1000** | — | 990 | — | — |

## 2. 各项吞吐（req/s，3 轮中位数；只列每个 profile 的主连接数，其他连接数见附录 A）

| 测试 | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.02M | 1.08M | **1.24M** | 1.19M | 1.03M | 1.10M | 912k | 954k |
| pipelined 4096c（不计分） | 6.69M | 6.92M | 8.86M | **9.37M** | 6.03M | 1.36M | 5.19M | 5.48M |
| limited-conn 4096c | 814k | 859k | 862k | **879k** | 814k | 857k | 733k | 787k |
| async 32000c | 708k | 603k | 627k | **881k** | 557k | 688k | 480k | 524k |
| json-comp 4096c | 222k | 225k | **247k** | 231k | 180k | 148k | 138k | 111k |
| json-tls 4096c | **444k** | 444k | 414k | 418k | 343k | 326k | 392k | 338k |
| static-tls 1024c（不计分） | **333k** | 331k | 322k | — | 131k | 207k | 155k | 325k |
| baseline-h2 256c | 6.65M | **6.69M** | 4.79M | 5.15M | — | — | 1.45M | 4.18M |
| static-h2 256c | 789k | **796k** | 534k | 398k | — | — | 146k | 608k |
| baseline-h2c 256c | **7.06M** | 7.05M | 5.14M | 5.24M | — | — | — | 4.44M |
| json-h2c 1024c | 1.15M | 1.15M | **1.39M** | 1.21M | — | — | — | 779k |
| baseline-h3 64c | 1.99M | 1.99M | 2.02M | — | — | — | — | **2.10M** |
| static-h3 64c | 400k | 399k | **403k** | — | — | — | — | 400k |
| unary-grpc 256c | 3.17M | 3.17M | **3.28M** | — | — | — | — | 1.83M |
| unary-grpc-tls 256c | 3.07M | 3.07M | **3.10M** | — | — | — | — | 1.78M |
| echo-ws 512c | 1.10M | 1.25M | **1.50M** | 1.33M | — | 1.36M | — | — |
| echo-ws-pipeline 512c | 16.07M | 18.06M | **21.62M** | 19.50M | — | 19.05M | — | — |
| echo-ws-limited 512c | 817k | 856k | 857k | 856k | — | **863k** | — | — |

固定速率 profile（服务的负载相同，比的是代价和延迟）：

| | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| latency-10k CPU µs/请求 | 11.69 | 9.54 | **8.92** | 9.48 | 11.53 | 12.17 | 10.74 | 19.12 |
| latency-10k p99 / 平均 | 56µs / 38µs | 50 / 41 | 49 / 40 | 50 / 42 | 52 / 44 | 55 / 44 | 51 / 41 | 54 / 48 |
| latency-1m 实际速率比 | 0.997 | 0.997 | 0.997 | 0.997 | 0.983 | 0.997 | 0.955 | 0.937 |
| latency-1m CPU µs/请求 | 7.76 | 7.79 | **6.99** | 7.27 | 8.00 | 7.91 | 8.35 | 8.40 |
| latency-1m p99 / 平均 | 12.0ms / 1.50ms | 3.55ms / 240µs | **1.50ms / 132µs** | 2.40ms / 166µs | 1.36s / 143ms | 2.08ms / 146µs | 850ms / 409ms | 1.86s / 598ms |
| 8gbit CPU µs/请求 | 20.25 | **17.94** | 20.46 | 21.84 | 25.65 | 23.40 | 24.88 | 30.46 |
| 8gbit p99 / 平均 | 65µs / 66µs | 61 / 60 | 70 / 84 | 335 / 58 | 81 / 119 | 69 / 57 | 82 / 138 | 1.4ms / 338µs |

ntex、actix、fib 在 latency-1m 达不到 1M/s 的目标速率（benchmark.sh 给出了 “offered rate fell short” 警告）：
它们在 8 个 CPU 上已经饱和，请求开始排队，所以平均延迟是几百毫秒。

## 3. 延迟（p50 / p99，3 轮中位数）

| 测试 | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 3.46 / 12.4ms | 3.72 / 7.36 | 3.32 / **3.60** | 3.34 / 6.58 | 3.98 / 4.65 | 1.32 / 24.3 | 4.38 / 5.06 | 4.30 / 8.22 |
| pipelined 4096c | 8.46 / 29.6 | 9.46 / 9.75 | 7.36 / 7.91 | 6.95 / **7.64** | 11.0 / 11.9 | 49.0 / 107.5 | 12.6 / 13.0 | 12.3 / 22.6 |
| limited-conn 4096c | 3.49 / 28.8 | 4.14 / 9.97 | 4.28 / 6.39 | 4.21 / **6.16** | 4.97 / 9.94 | 3.55 / 20.3 | 3.50 / 27.4 | 4.93 / 12.3 |
| async 32000c | 37.3 / 127.1 | 54.7 / 56.7 | 49.5 / 60.0 | 36.1 / **38.1** | 58.5 / 65.3 | 11.9 / 200.3 | 68.5 / 70.6 | 58.8 / 96.8 |
| json-comp 4096c | 14.0 / 71.8 | 17.6 / 48.3 | 16.4 / **26.2** | 17.1 / 42.1 | 22.6 / 37.9 | 1.07 / 662 | 29.0 / 49.5 | 41.1 / 62.9 |
| baseline-h2 256c | 1.91 / 4.97 | 1.90 / **3.77** | 5.24 / 8.23 | 4.35 / 9.80 | — | — | 17.3 / 21.8 | 5.63 / 12.3 |
| baseline-h2c 1024c | 7.36 / 19.4 | 7.31 / **11.7** | 21.9 / 42.8 | 18.1 / 36.0 | — | — | — | 26.3 / 54.7 |
| static-h3 64c | 5.79 / 42.1 | 5.81 / 43.7 | 9.62 / **18.3** | — | — | — | — | 5.88 / 37.6 |
| unary-grpc 256c | 4.07 / 6.01 | 4.07 / **5.09** | 3.95 / 7.97 | — | — | — | — | 12.4 / 29.7 |
| echo-ws 4096c | 2.98 / 10.6 | 3.22 / 6.43 | 2.78 / **3.00** | 3.00 / 5.99 | — | 1.16 / 23.7 | — | — |

json-tls 和 static-tls 用 wrk 压测，wrk 只给平均延迟，没有分位数，所以不列。

## 4. CPU 与内存（HttpArena 采样）

CPU% 是 `docker stats` 在最好那次压测期间的平均值，服务端有 8 个逻辑 CPU，所以满载约 800%（采样有误差，会略超）：

| 测试 | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 800 | 781 | 772 | 817 | 825 | 833 | 857 | 847 |
| pipelined 4096c | 885 | 879 | 826 | 825 | 804 | 804 | 829 | 835 |
| json-tls 4096c | 691 | 677 | 664 | 608 | 762 | 774 | 760 | 734 |
| static-tls 1024c | 637 | 508 | 639 | — | 828 | 796 | 790 | 567 |
| baseline-h2c 256c | 718 | 697 | 782 | 809 | — | — | — | 774 |
| baseline-h3 64c | 256 | 258 | 388 | — | — | — | — | 491 |
| static-h3 64c | 548 | 536 | 740 | — | — | — | — | 683 |
| unary-grpc 256c | 668 | 604 | 612 | — | — | — | — | 798 |

内存峰值（MiB，HttpArena 的 `Mem`，3 轮中位数）：

| 测试 | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| latency-10k 1024c（几乎空载） | 91 | 97 | 52 | **11** | 69 | 51 | 61 | 38 |
| baseline/pipelined/limited 4096c | 139 | 139 | 147 | **40** | 181 | 200 | 187 | 70 |
| async 32000c | 427 | 373 | 928 | **224** | 927 | 1434 | 1434 | 493 |
| json-tls 4096c | 198 | 227 | 693 | 145 | 243 | 397 | 238 | **132** |
| static-tls 1024c | 224 | 243 | 306 | — | 2355 | 123 | 1126 | **59** |
| baseline-h2c 4096c | 148 | 169 | 4506 | **107** | — | — | — | 1434 |
| json-h2c 4096c | 244 | 223 | 5632 | 228 | — | — | — | 3891 |
| echo-ws 16384c | 265 | 254 | 706 | **142** | — | 759 | — | — |

每个（profile, 连接数）的完整 CPU、内存、延迟见附录 A。

## 5. akio：WorkStealing vs EventLoops

| 测试 | steal / evloop（吞吐；固定速率行为 CPU/请求） | 每轮比值（范围） | p99 steal vs evloop |
|---|---:|---:|---:|
| baseline 4096c | **0.952** | 0.954 (0.951–0.955) | 12.4 vs 7.36ms |
| pipelined 4096c | 0.967 | 0.967 (0.963–0.978) | 29.6 vs 9.75ms |
| limited-conn 4096c | **0.947** | 0.948 (0.946–0.953) | 28.8 vs 9.97ms |
| async 32000c | **1.173** | 1.176 (1.169–1.176) | 127 vs 56.7ms |
| latency-10k（CPU/请求，越低越好） | **1.225** | 1.225 (1.215–1.239) | 56 vs 50µs |
| latency-1m（CPU/请求） | 0.996 | 0.997 (0.985–0.999) | **12.0 vs 3.55ms，平均 1.50ms vs 240µs** |
| 8gbit（CPU/请求） | **1.129** | 1.129 (1.098–1.180) | 65 vs 61µs |
| json-comp 4096c / 16384c | 0.988 / 0.984 | | 71.8 vs 48.3ms / 380 vs 463ms |
| json-tls、static-tls | 1.001、1.005 | | （wrk 无分位数） |
| H/2、h2c、H/3、gRPC（13 项） | 0.992–1.009 | 都跨过 1 或贴着 1 | steal 的 p99 普遍高 10–70%（json-h2c 4096c：476 vs 145ms） |
| echo-ws 512c / 4096c / 16384c | **0.880** / 0.955 / 0.982 | 0.883 (0.878–0.904) / … | 949 vs 797µs / 10.6 vs 6.43ms / 42.3 vs 18.4ms |
| echo-ws-pipeline 512c / 4096c / 16384c | **0.890** / 0.960 / 0.976 | | 1.03 vs 0.89ms / 11.7 vs 7.19 / 64.7 vs 18.9 |
| echo-ws-limited 512c / 4096c | 0.955 / 0.973 | | 1.00 vs 0.64ms / 12.1 vs 5.59 |

每轮比值的范围都很窄（大多在 ±1% 以内），所以下面的差异都是真实存在的，不是噪声。

- **综合分**：H/1.1 上 steal 比 evloop 少 392 分（−5.4%），WS 少 149 分（−5.5%），H/2、H/3、gRPC 两者持平。
  H/1.1 的分差主要来自：latency-1m −228（延迟：平均 1.50ms vs 240µs），baseline 加 limited-conn −94，
  latency-10k −84（每请求 CPU +22%），8gbit −70（每请求 CPU +13%）；async +119 抵回来一部分。
- **steal 吞吐低的地方**：短请求、连接数多、每个连接的活很轻（baseline、limited-conn、echo-ws 512c）。
  这时每一轮（读、处理、写）只有几微秒，任务入队/出队、唤醒和跨核迁移的固定开销占比就高了；
  另外，连接在不同 worker 之间换来换去，缓存局部性也丢了。连接数越多，每次 epoll 拿到的就绪连接越多，开销被摊薄，
  所以 echo-ws 从 512c 的 −12% 收敛到 16384c 的 −2%。
- **steal 赢的地方**：async（32000 个连接，每个请求等 10ms）+17%。在 event-loops 下，SO_REUSEPORT 的哈希决定连接落在哪个线程，
  定时器到期后只能由连接所属的那个线程处理，负载不均就会拖慢；而 steal 能把就绪的连接分给空闲的 worker。
  不过 steal 的 p99 是 127ms，evloop 是 56.7ms：分摊之后中位数变好了，但尾部变长了。
- **steal 的尾延迟一律更长**：几乎每一项的 p99 都更差，latency-1m 的平均延迟是 evloop 的 6 倍。
  按 ADR-104 的设计，默认只有 1 个 driver（一个 epoll 实例，放在锁后面）；忙碌的 worker 每 61 轮才非阻塞地 poll 一次 driver
  （沿用 Tokio 的 `event_interval`）。在 1M/s 的负载下，一个连接从就绪到被某个 worker 取走，要等到某个 worker 跑满这 61 轮，
  于是请求在队列里排队（按 Little 定律，平均延迟高就意味着在途请求多）。
- **低负载下 steal 更费 CPU**：latency-10k 时每请求的 CPU 多 22%，8gbit 多 13%。负载低时 worker 常常 park，
  每来一个请求，拿着 driver 的那个 worker 就要唤醒另一个 worker 去 steal（futex 唤醒，再加一次线程切换）；
  而 event-loops 下是同一个线程直接从 epoll_wait 返回就开始处理。
- **两种模式持平的地方**：H/2、h2c、gRPC、H/3、TLS。这些场景每个连接上的活很重（多路复用、加解密），
  调度开销可以忽略；H/3 本来就不受这个开关影响。

结论：对 HttpArena 这类“连接多、每个连接上的活都差不多重”的负载来说，WorkStealing 这个默认值在 H/1.1 和 WS 上要付出约 5.5% 的综合分，
尾延迟也明显更差，只有 async 一项受益。工作窃取真正有用的场景（少量重连接、慢回调、连接分布不均）这套基准测不到。

## 6. 各框架的长处与短处

**aegon（C++26，io_uring，每核一个事件循环）**
- 架构：multishot accept/recv，搭配 provided buffer ring；请求直接在接收缓冲区里原地解析；协程处理器 + 用户态定时器；
  发送也走 ring，所以热路径上几乎没有收发相关的系统调用；JSON 用 Glaze，gzip 用 libdeflate。
- 赢在：H/1.1 baseline（1.24M，第一）、json-comp（libdeflate 比纯 Rust 的 deflate 快）、全部 WS（echo-ws 1.50M，比 akio-evloop 高 20%）、
  gRPC、latency-1m（CPU/请求 6.99µs，p99 1.5ms，都是全场最好）；尾延迟非常稳（baseline 的 p99 只有 3.6ms）。
- 输在：H/2 吞吐比 akio 低约 30%（baseline-h2 4.79M vs 6.69M）；H/2 的内存会随连接数爆涨
  （h2c 4096c 4.5 GiB，json-h2c 5.6 GiB，应该是每个流都预分配了缓冲）；async 只有 627k；空载内存 52 MiB。

**viltrum（V，每 CPU 一个 SO_REUSEPORT epoll worker）**
- 架构：框架内每请求零分配（CI 强制检查）；pipelining 时把一批响应合并成一次 write；编译期生成 JSON 编码；
  自己实现 DEFLATE、TLS 的常用握手路径和 AES-GCM 记录层；WS 消息以读缓冲区视图的形式交给处理器。
- 赢在：H/1.1 综合第一；pipelined 9.37M（比 akio 高 35%）；async 881k（全场最高，p99 也最低）；内存最省，
  几乎所有项目都是全场最低（空载 11 MiB，4096 个连接 40 MiB，akio 是 139 MiB）。
- 输在：H/2 静态文件 398k（只有 akio 的一半）；没有 H/3、gRPC，也没有订阅 static-tls；8gbit 的 p99 有 335µs。

**dusty（Zig，zio 多线程异步运行时，能用 io_uring 时用 io_uring）**
- 赢在：echo-ws-limited 第一；baseline 1.10M；p50 极低（baseline 1.32ms）。
- 输在：延迟呈双峰分布，p50 很小，p99 却很大（baseline 24ms，json-comp 4096c 662ms、16384c 2.7s），
  说明调度不公平，有的连接长时间得不到服务；pipelined 只有 1.36M（没有合并 pipelining 的写）；
  json-comp 148k（用的是 std.json + 标准库 gzip）；内存偏高（async 1.4 GiB）。

**ntex（Rust，ntex 4 自带运行时，每线程一个）**
- 中规中矩：baseline 1.03M ≈ akio-steal。
- 输在：latency-1m 达不到目标速率（0.983，p99 1.36s）；static-tls 每次请求都从磁盘读文件（131k，内存 2.3 GiB）；
  没有订阅 H/2、gRPC、WS。

**actix（Rust，actix-rt：每个 worker 一个单线程的 tokio 运行时）**
- 赢在：json-tls 392k，在非自研 TLS 的条目里不错（rustls）。
- 输在：H/1.1 解析和响应路径比较重（baseline 912k，CPU 857%）；latency-1m 达不到目标速率（0.955，平均延迟 409ms）；
  H/2 很弱（1.45M，h2 crate 加上 actix 的分发层）；静态文件走 blocking 线程池从磁盘读（static-h2 146k，p99 2s，内存 2.5 GiB）。

**fib（Go，prefork 进程 + 边沿触发 epoll + 逻辑 worker 池上的“轮”）**
- 架构：每两个 CPU 一个子进程，各自有独立的堆，靠 SO_REUSEPORT 共享端口；每个连接的一轮由任意一个空闲 worker 执行，
  这正是 akio WorkStealing 模式的原型。
- 赢在：H/3 第一（2.10M，自己实现的 QUIC）；static-tls 325k，只用 59 MiB；static-h3 和 akio 持平。
- 输在：H/1.1 综合最低（Go 的 GC 加上 net/http 风格的 `*http.Request`）；latency-1m 达不到目标速率（0.937）；
  latency-10k 每请求 CPU 19µs（是 aegon 的 2 倍：GC 和调度器的固定开销在低负载时摊不掉）；json-comp 111k（Go 的 gzip）；
  gRPC 只有 akio 的 58%；H/2 在高连接数下内存 1.4–3.9 GiB。

**akio-evloop（Rust，每 CPU 一个 epoll 事件循环）**
- 赢在：H/2 和 h2c 遥遥领先（baseline-h2 6.69M，比第二名 viltrum 高 30%；static-h2 796k，比 aegon 高 49%），H/2 综合第一；
  json-tls 和 static-tls 第一（akio-tls）；8gbit 每请求 CPU 全场最低；gRPC 和 aegon 只差 1–3.5%；
  H/3 吞吐和 aegon、fib 持平，CPU 却只用了 258%（aegon 388%，fib 491%）；高连接数的 h2c 和 json-h2c 下，内存只有 aegon 的 1/25、
  fib 的 1/8～1/17（static-h2 例外：akio 400 多 MiB，高于 aegon 的 164 MiB）。
- 输在：H/1.1 小请求：baseline 落后 aegon 13%，pipelined 落后 viltrum 26%；WS 落后 aegon 17–20%；
  async 落后 viltrum 32%；json-comp 落后 aegon 9%；latency-1m 的 p99 是 aegon 的 2.4 倍；
  空载内存 97 MiB，viltrum 只有 11 MiB。

## 7. 对 akio 的建议（按收益排序；本次没有改动库代码）

1. **重新考虑 WorkStealing 是否适合做 HTTP 的默认调度**。本次测到：H/1.1 综合分 −5.4%、WS −5.5%，
   baseline −4.8%、echo-ws 512c −12%，latency-1m 平均延迟是 evloop 的 6 倍，低负载每请求 CPU +22%；收益只有 async +17%。
   可选做法：akio-http 的 listener 默认选 EventLoops；或者保留 WorkStealing，但先做下面第 2 条，再重新测一遍。
2. **WorkStealing 的就绪延迟**：在 1M/s 下测一下 `event_interval`（现在是 61）和 `WorkStealingConfig::pollers`
  （现在是 1 个放在锁后面的 driver）对 latency-1m 平均延迟和 p99 的影响；再看看能否像 Tokio 的 LIFO slot 那样，
  让刚就绪的连接留在把它 poll 出来的那个 worker 上，减少迁移。
   低负载时的 CPU：查一下 latency-10k 下每个请求带来几次 futex 唤醒（`perf stat -e syscalls:sys_enter_futex`）。
3. **H/1.1 小请求的路径**（baseline 比 aegon 低 13%）：对比两者每个请求的系统调用数和用户态指令数（ADR-114 对 WS 做过同样的分析）。
   aegon 用 io_uring 的 multishot recv 和 ring 内发送；akio 的 io_uring 后端还在用 `writev` 发送。
   这一项可以把 `AKIO_BACKEND=uring` 作为第三个条目再测一次。
4. **pipelining**（不计分，但差距最大：比 viltrum 低 26%）：确认一次读到的 16 个请求，其响应是不是合并成一次 write 发出去的，
   以及每个请求是否还有分配。
5. **WS echo**（比 aegon 低 17–20%）：ADR-114 已经找到原因，是 UTF-8 校验、unmask，以及每读一次就要 send 一次的系统调用；
   下一步是让 io_uring 的发送也走 ring。
6. **async**（比 viltrum 低 32%，evloop 的 p50 是 54.7ms）：每个请求要挂一个 `Context::after` 定时器，看一下 32000 个定时器
   在事件循环定时器结构上的开销和线程间的不均衡（steal 模式靠分摊拿到了 +17%，说明负载确实不均）。
7. **常驻内存**：空载 97 MiB，viltrum 是 11 MiB、fib 38 MiB。条目在 5 个 listener 上各开 8 个线程，用 mimalloc；
   值得拆开看一下 akio-buf 池、各 listener 的预分配和 QUIC 状态各占多少。4096 个连接时是 139 MiB，viltrum 40 MiB。
8. **json-comp**：akio-deflate 的 gzip level 1，对比 aegon 用的 libdeflate（落后 9%）。

## 8. 注意事项

- gpu51 只有 16 个逻辑 CPU，服务端分到 8 个，压测器也只有 8 个线程；官方 HttpArena 是在 64 个服务端 CPU 上跑的，
  所以绝对数值不能和官网对比。baseline-h3、limited-conn、echo-ws-limited 这几项各框架的结果挤在一起，
  很可能是压测器先到了上限，在这些项上的差异参考意义不大。
- 综合分是相对这 8 个条目归一化的；如果换一组对照框架，分数会变（名次多半不会）。
- 第 1 轮 aegon 的 static-h3 有一次压测器输出无效，那一项取的是另外两次里最好的一次。
- 跑测时 `rmem_max/wmem_max` 是 7.5 MB，和之前那些 HttpArena 运行一样（`tune.sh`）。跑完已恢复成 16 MiB。

## 附录

- `raw/rows.json`：每个（轮次, 框架, profile, 连接数）的最好那次结果（req/s、CPU%、内存、p50/p99/平均延迟、CPU µs/请求、速率比）。
- `raw/results-r{1,2,3,median}/`：HttpArena `site/data/results` 格式的结果文件；`raw/composite-*.json`：每轮的综合分和 3 轮中位数结果的综合分；
  `raw/points-median.json`：各 profile 的得分。
- `raw/logs.tar.gz`：3 轮的 benchmark.sh 原始日志（去掉了构建输出和 zrk 直方图）、`env.txt`、`progress`。
- `raw/tables.md`：附录 A，每个（profile, 连接数）的完整表格，以及 akio 两种模式在全部 34 个测试点上的对照。
- `tools/`：`round.sh`、`drive.sh`（在 gpu51 上怎么跑的）、`parse.py`（日志 → rows 和 results）、`composite.py`（调用 HttpArena 的打分）、
  `gen.py`（生成表格）、两个条目的 Dockerfile 和条目程序 `akio-entry-main.rs`。复现：把 akio 源码放到条目的 `akio-src/` 下，
  然后在 `quiet.sh run` 下执行 `round.sh 1..3`，再运行 `parse.py`、`composite.py`（在 HttpArena 的 `scripts/` 目录里运行）、`gen.py`。
