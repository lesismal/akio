# HttpArena 完整复测与 Resilience 抗压报告（2026-12-22/23，gpu51）

## 0. 测试环境、版本与方法

- **主机**：`gpu51`（AMD Ryzen 7 7800X3D，8 核 / 16 线程，61 GiB RAM，Ubuntu 24.04，Linux `7.0.0-44-generic` x86-64，裸机）。
- **HttpArena 版本**：官方最新 `main` [`3433ebf3e`](https://github.com/http-arena/HttpArena/commit/3433ebf3e)（`/root/arena/lesismal`），使用官方主机配置 `HOST_PROFILE=gpu51`（`scripts/lib/hosts/gpu51.sh`）。
- **akio 版本**：`main` 最新提交 `041b1aadb`（代码提交 `7ca90462b`，较 [12-02 报告](../httparena-2026-12-02/report.md) 的 `37580848` 合入了 352 个提交，包含 ADR-224 默认后端改回 epoll、M15-T55 `io_uring` `IOU_PBUF_RING_INC` 与 `LoopConn` 瘦身、M15-T39 连接发送队列上限、以及 M14-T04~T13 全量安全审计修复）。
- **akio 三种模式镜像**（同一个条目程序 `tools/akio-entry-main.rs`，仅通过环境变量切换调度与 I/O 后端，统一 `MIMALLOC_ALLOW_THP=0`、`encode_into_send_queue=true`、`akio_http::json` writer）：
  1. `akio-steal`：`AKIO_DEFAULT_SCHEDULING=work-stealing`（epoll 后端）
  2. `akio-evloop`：`AKIO_DEFAULT_SCHEDULING=event-loops`（默认 epoll 后端，ADR-224）
  3. `akio-uring`：`AKIO_DEFAULT_SCHEDULING=event-loops` + `AKIO_BACKEND=uring`（io_uring 后端）
- **对照框架（6 个，均为官方最新 `3433ebf3e` standard 配置）**：`aegon`、`viltrum`、`ntex`、`dusty`、`actix`、`fib`（连同 akio 三种模式共 **9 个框架**）。
- **压测前环境清理与隔离**：
  - 磁盘清理：删除 5 个历史 Rust/Go 编译缓存目录，释放约 107 GB（根分区使用率由 94% 降至 67%，剩余 145 GB）。
  - 停止干扰服务：压测全程停止 `qwen4.service`（释放 ~49.3 GB 内存与 `8081` TLS 端口）、`unattended-upgrades.service`、`cups.service`；每轮均在 `/root/akio-bench/quiet.sh run` 独占锁窗口内运行（停止 `fit-llm.service` / `gnome-remote-desktop.service`，16 核切换至 `performance` governor），压测前可用内存 58 GiB。
  - 压测与 Resilience 全部结束后已自动恢复 `qwen4`、`fit-llm`、`gnome-remote-desktop`、`unattended-upgrades`、`cups` 服务，回环 MTU 恢复 `65536`，sysctl 恢复原值。
- **压测方法**：
  - CPU 绑定：服务端 cpuset `0-3,8-11`（4 物理核 + SMT，满载 = `800%` CPU），压测器 `4-7,12-15`（8 线程）。
  - 轮次与稳定度：官方 `benchmark.sh` 每项跑 3 次取最优（`DURATION=5s`，`COOLDOWN_TEST=10s`，`COOLDOWN_RUN=5s`，`SKIP_BUILD=true` 复用已校验镜像避免中途重复编译），共跑 **3 轮**，每轮框架顺序轮转，轮间间隔 5 分钟。
  - 实测时间：R1 `22:38–01:22`、R2 `01:27–04:11`、R3 `04:16–07:01`（每轮均为 2h44m），**27/27 框架跑测全部 `rc=0`、零失败**，绝大多数项三轮波动在 `±0.1%–±0.6%`。
  - 打分：使用官方 `scripts/gen_leaderboard_data.py`（仅在本次 9 个框架内横向归一化）。
- **与 12-02 口径差异**：官方 `HOST_PROFILE=gpu51` 移除了 `pipelined`、`latency-1m`、`8gbit`，将 `async` 连接数由 `32000c` 调整为 `16384c`，加入了 `async-db`（1024c，Postgres sidecar），且 `system_tune()` 将回环 MTU 设为 `1500`；此外 `aegon`、`viltrum` 等对照框架自身也已升级到 `3433ebf3e` 最新版本。

---

## 1. 综合分排行（3 轮中位数）

| 排名 | 框架 | h1 | h2 | h3 | grpc | ws | 五项合计 | db（独立） |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| **1** | **akio-uring** | **3892** (#1) | **3747** (#1) | 1969 (#3) | 1991 (#3) | 2968 (#2) | **14567** | — |
| **2** | **akio-evloop** | 3790 (#3) | 3748 (#2) | 1972 (#2) | **2000** (#1) | 2815 (#4) | **14325** | — |
| **3** | **aegon** | 3861 (#2) | 3709 (#4) | 1950 (#4) | 1813 (#5) | **2985** (#1) | **14318** | — |
| **4** | **akio-steal** | 3664 (#5) | 3720 (#3) | **1974** (#1) | 1996 (#2) | 2727 (#6) | **14081** | — |
| 5 | viltrum | 3716 (#4) | 3119 (#5) | 1947 (#5) | 1892 (#4) | 2921 (#3) | 13595 | **1000** (#1) |
| 6 | fib | 2778 (#9) | 2027 (#6) | 1847 (#6) | 927 (#6) | — | 7580 | 925 (#5) |
| 7 | dusty | 3216 (#7) | — | — | — | 2760 (#5) | 5976 | 934 (#2) |
| 8 | ntex | 3529 (#6) | — | — | — | — | 3529 | 932 (#3) |
| 9 | actix | 3081 (#8) | 388 (#7) | — | — | — | 3469 | 928 (#4) |

> 注：括号内名次来自官方 `composite-median.json`；各列中位数为三轮独立综合分的中位数（因此 `akio-evloop` 的 h2 三轮中位数 3748 略高于 `akio-uring` 的 3747，而中位数结果直接打分时 `akio-uring` 3753.9 居 #1、`akio-evloop` 3747.0 居 #2）。未订阅 `async-db` 的框架不计 db 分。

**核心结论**：
- **`akio-uring` 夺得全场总分第 1（14567）**，同时拿下 **H1 第 1**、**H2 第 1**，WS 仅差 `aegon` 0.6% 排第 2；
- **`akio-evloop`（epoll）总分第 2（14325）**，微弱领先 `aegon`（14318），并拿下 **gRPC 满分第 1（2000）**；
- **akio 三种模式包揽 H2（#1/#2/#3）、H3（#1/#2/#3）和 gRPC（#1/#2/#3）前三名**。

---

## 2. 全量分项对比（吞吐 / 延迟 / CPU% / 内存峰值，3 轮中位数）

说明：
- 吞吐项显示 `req/s`；定额项 `latency-10k` 显示精确 cgroup `CPU µs/req`（越小越省 CPU）。
- **CPU%**：最佳单次运行期间 `docker stats` 平均 CPU（800% = 服务端 8 逻辑核满载）。
- **Mem**：峰值内存（MiB）。右侧列出全场最低内存值便于参考。

### 2.1 核心 5 强横向总览（akio 三模式 vs aegon vs viltrum）

| 测试项 | 全场最优 | uring | evloop | steal | aegon | viltrum | CPU% (`u / e / s / aeg / vil`) | Mem MiB (`u / e / s / aeg / vil` · 最低) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | aegon 1.24M | 1.22M | 1.08M | 1.04M | **1.24M** | 1.21M | 765 / 773 / 787 / 762 / 768 | 60 / 49 / 52 / 125 / **46** · 46 |
| limited-conn 4096c | viltrum 822k | 812k | 820k | 804k | 819k | **822k** | 705 / 745 / 758 / **650** / 724 | 65 / 54 / 60 / 112 / **48** · 48 |
| json-comp 4096c | **akio-uring 347k** | **347k** | 329k | 324k | 254k | 262k | 805 / 817 / 816 / 803 / 799 | 64 / 48 / 52 / 112 / **46** · 46 |
| json-comp 16384c | **akio-uring 328k** | **328k** | 313k | 316k | 247k | 253k | 798 / 802 / 792 / 806 / 801 | 191 / 133 / **111** / 212 / 153 · 76 (dusty) |
| json-tls 4096c | **akio-evloop 431k** | 427k | **431k** | 430k | 428k | 406k | 507 / 522 / 640 / **499** / 566 | 105 / **89** / 92 / 363 / 144 · 89 |
| static-tls 1024c | **akio-evloop 324k** | 321k | **324k** | 318k | 323k | 309k | 501 / 494 / 619 / **392** / 724 | 79 / 59 / **43** / 159 / 95 · 43 |
| latency-10k 1024c | aegon 8.50 µs | 9.94 µs | 9.42 µs | 10.64 µs | **8.50 µs** | 10.10 µs | 10 / 9 / 11 / **8** / 10 | 19 / **14** / **14** / 83 / 16 · 14 |
| async 16384c | aegon 875k | 695k | 700k | 666k | **875k** | 772k | **551** / 635 / 677 / 804 / 626 | 138 / 128 / 166 / 188 / **110** · 110 |
| async-db 1024c | viltrum 91k | — | — | — | — | **91k** | — / — / — / — / **252** | — / — / — / — / **37** · 37 |
| baseline-h2 256c | viltrum 6.67M | 6.64M | **6.67M** | 6.59M | 5.66M | **6.67M** | 639 / 663 / 700 / **130** / 225 | 21 / **15** / 17 / 125 / 24 · 15 |
| baseline-h2 1024c | viltrum 6.46M | 6.39M | 6.43M | 6.34M | 5.44M | **6.46M** | 626 / 645 / 672 / **148** / 264 | 49 / **37** / 40 / 223 / 61 · 37 |
| static-h2 256c | aegon 793k | 766k | 762k | 764k | **793k** | 418k | 774 / 777 / 773 / **412** / 787 | 222 / 210 / 186 / 238 / **171** · 171 |
| static-h2 1024c | **akio-uring 760k** | **760k** | 759k | 743k | 709k | 405k | 767 / 767 / 770 / **428** / 773 | 426 / 500 / 523 / 608 / **237** · 237 |
| baseline-h2c 256c | **akio-steal 7.06M** | 7.00M | 7.02M | **7.06M** | 6.47M | 7.03M | 687 / 701 / 736 / **128** / 214 | 18 / **11** / **11** / 108 / 17 · 11 |
| baseline-h2c 1024c | **akio-evloop 6.84M** | 6.83M | **6.84M** | 6.80M | 6.03M | 6.80M | 662 / 678 / 689 / **124** / 211 | 34 / **21** / 22 / 184 / 36 · 21 |
| baseline-h2c 4096c | **akio-uring 6.23M** | **6.23M** | 6.20M | 6.20M | 5.34M | 6.04M | 609 / 614 / 638 / **121** / 201 | 93 / **61** / 64 / 500 / 105 · 61 |
| json-h2c 1024c | aegon 2.54M | 1.93M | 1.91M | 1.91M | **2.54M** | 1.51M | 775 / 773 / 775 / 776 / 786 | 63 / **38** / **38** / 195 / 242 · 38 |
| json-h2c 4096c | aegon 2.45M | 1.87M | 1.86M | 1.86M | **2.45M** | 1.47M | 772 / 774 / 774 / 767 / 777 | 116 / **88** / **88** / 528 / 885 · 88 |
| baseline-h3 64c | viltrum 2.10M | 2.05M | 2.05M | 2.05M | 2.01M | **2.10M** | 301 / 299 / 300 / 373 / **207** | 34 / 30 / 30 / 120 / **24** · 24 |
| static-h3 64c | **akio-evloop / aegon 407k** | 405k | **407k** | **407k** | **407k** | 385k | 601 / 600 / **599** / 745 / 781 | 229 / 229 / 228 / **129** / 335 · 129 |
| unary-grpc 256c | **akio-evloop 3.25M** | 3.24M | **3.25M** | 3.24M | 2.98M | 3.05M | 603 / 610 / 648 / 280 / **183** | 77 / 67 / 70 / 120 / **50** · 50 |
| unary-grpc 1024c | **akio-uring / evloop 3.12M** | **3.12M** | **3.12M** | 3.11M | 2.90M | 2.99M | 620 / 617 / 646 / 277 / **199** | 215 / 208 / 239 / 215 / **160** · 160 |
| unary-grpc-tls 256c | **akio-evloop 3.15M** | 3.14M | **3.15M** | 3.14M | 2.80M | 2.95M | 586 / 593 / 632 / 272 / **197** | 82 / 73 / 76 / 122 / **53** · 53 |
| unary-grpc-tls 1024c | **akio-evloop 2.99M** | 2.96M | **2.99M** | 2.97M | 2.68M | 2.82M | 600 / 602 / 636 / 287 / **253** | 260 / 234 / 263 / 257 / **176** · 176 |
| echo-ws 512c | aegon 1.41M | 1.38M | 1.24M | 1.19M | **1.41M** | 1.33M | 767 / 779 / 778 / 762 / 771 | 17 / **11** / 12 / 87 / 12 · 11 |
| echo-ws 4096c | aegon 1.38M | 1.34M | 1.22M | 1.18M | **1.38M** | 1.30M | 748 / 769 / 758 / 760 / 749 | 62 / 45 / 48 / 152 / **43** · 43 |
| echo-ws 16384c | viltrum 1.12M | 1.06M | 1.01M | 977k | 1.09M | **1.12M** | 753 / 774 / 757 / **730** / 744 | 177 / 165 / 170 / 371 / **146** · 146 |
| echo-ws-pipeline 512c | **akio-uring 20.30M** | **20.30M** | 18.56M | 17.89M | 20.18M | 19.19M | 765 / 778 / 784 / 770 / 779 | 17 / **11** / **11** / 87 / 12 · 11 |
| echo-ws-pipeline 4096c | **akio-uring 19.47M** | **19.47M** | 17.91M | 17.31M | 19.28M | 18.58M | 765 / 771 / 764 / 760 / 767 | 55 / 46 / 49 / 152 / **42** · 42 |
| echo-ws-pipeline 16384c | viltrum 16.05M | 15.91M | 15.01M | 14.51M | 15.83M | **16.05M** | 742 / 775 / 758 / 743 / **731** | 177 / 164 / 170 / 373 / **144** · 144 |
| echo-ws-limited 512c | dusty / viltrum / evloop 803k | 799k | **803k** | 788k | 798k | **803k** | 720 / 750 / 754 / **682** / 733 | 26 / 20 / 23 / 94 / **17** · 17 |
| echo-ws-limited 4096c | viltrum 782k | 774k | 780k | 767k | 776k | **782k** | 704 / 724 / 749 / **651** / 712 | 69 / 58 / 64 / 169 / **50** · 50 |

### 2.2 其余 4 个对照框架摘要（ntex / dusty / actix / fib，吞吐 · CPU% · Mem MiB）

| 测试项 | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|
| baseline 4096c | 1.12M · 773% · 191M | 1.04M · 794% · 195M | 881k · 805% · 174M | 887k · 803% · 69M |
| limited-conn 4096c | 811k · 744% · 195M | 788k · 755% · 228M | 709k · 761% · 184M | 716k · 740% · 65M |
| json-comp 4096c | 246k · 796% · 204M | 147k · 780% · 67M | 137k · 789% · 239M | 108k · 785% · 140M |
| json-comp 16384c | 232k · 789% · 440M | 147k · 770% · 76M | 135k · 791% · 600M | 107k · 773% · 393M |
| json-tls 4096c | 334k · 653% · 220M | 317k · 776% · 400M | 382k · 753% · 239M | 327k · 756% · 114M |
| static-tls 1024c | 301k · 613% · 131M | 207k · 793% · 118M | 155k · 791% · 1126M | 314k · 598% · 43M |
| async-db 1024c | 85k · 352% · 179M | 85k · 429% · 121M | 85k · 384% · 133M | 84k · 690% · 108M |
| latency-10k 1024c | 10.31 µs · 10% · 69M | 12.31 µs · 12% · 51M | 11.05 µs · 11% · 67M | 23.44 µs · 23% · 17M |
| async 16384c | 701k · 784% · 400M | 676k · 828% · 740M | 639k · 731% · 538M | 573k · 768% · 271M |
| baseline-h2 256c / 1024c | — | — | 1.46M / 1.16M · 767/768% · 189/634M | 3.74M / 3.00M · 768/766% · 112/336M |
| static-h2 256c / 1024c | — | — | 145k / 144k · 788/780% · 1741/2662M | 619k / 525k · 774/765% · 297/743M |
| baseline-h2c 256 / 1024 / 4096c | — | — | — | 3.87M / 3.24M / 3.00M · 774/765/754% · 104/332/950M |
| json-h2c 1024c / 4096c | — | — | — | 685k / 632k · 764/757% · 603/2150M |
| baseline-h3 / static-h3 64c | — | — | — | 1.91M / 382k · 502/779% · 62/134M |
| unary-grpc 256c / 1024c | — | — | — | 1.57M / 1.38M · 770/763% · 173/620M |
| unary-grpc-tls 256c / 1024c | — | — | — | 1.55M / 1.32M · 773/762% · 175/599M |
| echo-ws 512 / 4096 / 16384c | — | 1.28M / 1.20M / 1.02M · 779/777/786% · 28/193/755M | — | — |
| echo-ws-pipeline 512 / 4096 / 16384c | — | 17.66M / 16.21M / 14.50M · 785/793/796% · 28/193/754M | — | — |
| echo-ws-limited 512c / 4096c | — | 803k / 767k · 767/732% · 38/223M | — | — |

完整逐项明细表（含每项 p50、p99、三轮 `±` 波动）见 [`raw/tables.md`](raw/tables.md)。

---

## 3. akio 三种模式深度对比（WorkStealing vs EventLoops/epoll vs EventLoops/io_uring）

| 测试项 | steal | evloop (epoll) | uring (io_uring) | steal / evloop | uring / evloop | CPU% (`s / e / u`) | Mem MiB (`s / e / u`) | p99 (`s / e / u`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.04M | 1.08M | **1.22M** | 0.961 | **1.127** | 787 / 773 / **765** | 52 / **49** / 60 | 4.76 / 7.27 / **3.56ms** |
| limited-conn 4096c | 804k | **820k** | 812k | 0.981 | 0.991 | 758 / 745 / **705** | 60 / **54** / 65 | **6.87** / 7.15 / 7.42ms |
| json-comp 4096c | 324k | 329k | **347k** | 0.986 | **1.056** | 816 / 817 / **805** | 52 / **48** / 64 | 77.7 / 32.9 / **14.8ms** |
| json-comp 16384c | 316k | 313k | **328k** | 1.010 | **1.047** | **792** / 802 / 798 | **111** / 133 / 191 | 580 / 373 / **63.2ms** |
| json-tls 4096c | 430k | **431k** | 427k | 0.997 | 0.990 | 640 / 522 / **507** | 92 / **89** / 105 | — |
| static-tls 1024c | 318k | **324k** | 321k | 0.984 | 0.992 | 619 / **494** / 501 | **43** / 59 / 79 | — |
| latency-10k 1024c | 10.64 µs | **9.42 µs** | 9.94 µs | 1.130× | 1.055× | 11 / **9** / 10 | **14** / **14** / 19 | 61 / **50** / **50µs** |
| async 16384c | 666k | **700k** | 695k | 0.951 | 0.992 | 677 / 635 / **551** | 166 / **128** / 138 | 37.2 / 26.0 / **25.4ms** |
| baseline-h2 256c | 6.59M | **6.67M** | 6.64M | 0.988 | 0.996 | 700 / 663 / **639** | 17 / **15** / 21 | 5.68 / 3.83 / **3.30ms** |
| baseline-h2 1024c | 6.34M | **6.43M** | 6.39M | 0.986 | 0.994 | 672 / 645 / **626** | 40 / **37** / 49 | 22.2 / **16.6** / 19.4ms |
| static-h2 256c | 764k | 762k | **766k** | 1.003 | 1.006 | **773** / 777 / 774 | **186** / 210 / 222 | 16.1 / 19.8 / **13.5ms** |
| static-h2 1024c | 743k | 759k | **760k** | 0.979 | 1.001 | 770 / **767** / **767** | 523 / 500 / **426** | 59.1 / 79.3 / **49.0ms** |
| baseline-h2c 256c | **7.06M** | 7.02M | 7.00M | 1.005 | 0.997 | 736 / 701 / **687** | **11** / **11** / 18 | **2.27** / 2.98 / 3.20ms |
| baseline-h2c 1024c | 6.80M | **6.84M** | 6.83M | 0.994 | 0.999 | 689 / 678 / **662** | 22 / **21** / 34 | 18.6 / 15.7 / **10.1ms** |
| baseline-h2c 4096c | 6.20M | 6.20M | **6.23M** | 1.000 | 1.006 | 638 / 614 / **609** | 64 / **61** / 93 | 51.9 / **50.2** / 53.1ms |
| json-h2c 1024c | 1.91M | 1.91M | **1.93M** | 1.002 | 1.015 | 775 / **773** / 775 | **38** / **38** / 63 | 20.4 / 27.7 / **20.3ms** |
| json-h2c 4096c | 1.86M | 1.86M | **1.87M** | 1.005 | 1.006 | 774 / 774 / **772** | **88** / **88** / 116 | 85.8 / 94.9 / **84.3ms** |
| baseline-h3 64c | **2.05M** | **2.05M** | **2.05M** | 1.001 | 1.000 | 300 / **299** / 301 | **30** / **30** / 34 | 2.90 / **2.64** / 2.74ms |
| static-h3 64c | **407k** | **407k** | 405k | 0.999 | 0.996 | **599** / 600 / 601 | **228** / 229 / 229 | 42.9 / **42.0** / 42.4ms |
| unary-grpc 256c | 3.24M | **3.25M** | 3.24M | 0.998 | 0.996 | 648 / 610 / **603** | 70 / **67** / 77 | 7.87 / **5.58** / 5.90ms |
| unary-grpc 1024c | 3.11M | **3.12M** | **3.12M** | 0.998 | 1.000 | 646 / **617** / 620 | 239 / **208** / 215 | 20.9 / **20.7** / 26.3ms |
| unary-grpc-tls 256c | 3.14M | **3.15M** | 3.14M | 0.999 | 0.997 | 632 / 593 / **586** | 76 / **73** / 82 | 7.51 / **6.88** / 7.41ms |
| unary-grpc-tls 1024c | 2.97M | **2.99M** | 2.96M | 0.995 | 0.991 | 636 / 602 / **600** | 263 / **234** / 260 | 27.3 / **23.5** / 31.7ms |
| echo-ws 512c | 1.19M | 1.24M | **1.38M** | 0.961 | **1.110** | 778 / 779 / **767** | 12 / **11** / 17 | 569 / 800 / **430µs** |
| echo-ws 4096c | 1.18M | 1.22M | **1.34M** | 0.966 | **1.105** | 758 / 769 / **748** | 48 / **45** / 62 | 3.78 / 6.47 / **3.18ms** |
| echo-ws 16384c | 977k | 1.01M | **1.06M** | 0.967 | **1.051** | 757 / 774 / **753** | 170 / **165** / 177 | 20.8 / 17.4 / **17.1ms** |
| echo-ws-pipeline 512c | 17.89M | 18.56M | **20.30M** | 0.964 | **1.094** | 784 / 778 / **765** | **11** / **11** / 17 | 614 / 852 / **466µs** |
| echo-ws-pipeline 4096c | 17.31M | 17.91M | **19.47M** | 0.967 | **1.087** | **764** / 771 / 765 | 49 / **46** / 55 | 4.29 / 7.10 / **3.59ms** |
| echo-ws-pipeline 16384c | 14.51M | 15.01M | **15.91M** | 0.967 | **1.060** | 758 / 775 / **742** | 170 / **164** / 177 | 21.9 / 18.3 / **18.0ms** |
| echo-ws-limited 512c | 788k | **803k** | 799k | 0.981 | 0.995 | 754 / 750 / **720** | 23 / **20** / 26 | 770 / **714** / 865µs |
| echo-ws-limited 4096c | 767k | **780k** | 774k | 0.983 | 0.992 | 749 / 724 / **704** | 64 / **58** / 69 | 6.32 / **5.36** / 7.50ms |

**模式特征总结**：
- **`akio-uring`**：I/O 密集的 H1 `baseline`（+12.7%）、`json-comp`（+4.7~5.6%）和全部 WebSocket 项（+5.1~11.0%）优势明显，且 **p99 尾延迟大幅收窄**（`baseline` 3.56 vs 7.27ms，`json-comp 16384c` 63.2 vs 372.9ms），几乎全项 CPU% 最低；得益于 M15-T55（`IOU_PBUF_RING_INC` 与 `LoopConn` 瘦身），相比 `akio-evloop` 的额外内存开销已从 12-02 的 ~35 MiB 压缩至仅 **5–18 MiB**（高并发 `json-comp 16384c` 多 ~58 MiB，`static-h2 1024c` 反而比 epoll 少 74 MiB）。
- **`akio-evloop`（epoll）**：内存最省（多数项目全场最低）、`latency-10k` CPU/请求最低（9.42 µs/req），并在 H2/gRPC/TLS 等受协议栈或压测端限制的项目上拿到最高吞吐。
- **`akio-steal`（work-stealing）**：适合负载不均场景，但在均匀压测下因跨核迁移/唤醒开销，在 H1 `baseline`（-3.9%）、`async`（-4.9%）、WS（-3.3~3.9%）和 `latency-10k`（+13.0% CPU/req）略低于 `evloop`，TLS 场景 CPU% 偏高 ~118–125 个百分点。

---

## 4. 相对 12-02 的变化与对手格局演进

完整对比见 [`delta.md`](delta.md)（注意 12-02 的 `akio-evloop` 当时跑的是 `io_uring`，而本次 `akio-evloop` 跑 epoll、`akio-uring` 跑 io_uring，且本次新增了官方 `lo mtu 1500`）。

- **与 12-02 同后端对比**（12-02 `akio-evloop [uring]` vs 本次 `akio-uring`）：
  - **内存显著下降**：得益于 M15-T55，`baseline` 82→60 MiB（-27%）、`echo-ws 512c` 47→17 MiB（-64%）、`latency-10k` 48→19 MiB（-60%）、`baseline-h2c 256c` 46→18 MiB（-61%）。
  - **H3 & gRPC 小幅提升**：`baseline-h3` +3.1%、`static-h3` +1.8%、`unary-grpc` / `unary-grpc-tls` +2.4–3.2%（对照组反而下降 10–11%，使 akio 一举包揽 gRPC 前三！）。
  - **需关注的回退/内存增长点**：`static-h2 1024c` 内存由 252–266 MiB 升至 426–523 MiB；`akio-steal` 的 `latency-10k` 由 9.38 升至 10.64 µs/req（+13.4%）。
- **对手关键进步**：
  - **`aegon`**：新版 `json-h2c` 从 ~1.3M 暴涨至 **2.54M / 2.45M**（领先 akio +31%），`async 16384c` 达 875k（领先 akio +25%），且在 `baseline-h2/h2c`（CPU 121–148% vs akio 609–736%）和 `unary-grpc`（CPU 272–287% vs akio 586–648%）的 CPU 效率大幅领先；不过其内存仍显著高于 akio（多项高出 3–8 倍）。
  - **`viltrum`**：新版完整覆盖 H3、gRPC 与 async-db，在 `baseline-h2`（225–264% CPU）、`baseline-h3`（207% CPU）、`unary-grpc`（183–253% CPU）及 `async-db`（91k，252% CPU，37 MiB）表现出色，但 `static-h2` 和 `json-h2c` 明显弱于 akio。

---

## 5. 官方 `/resilience` 抗压测试报告（akio 三种模式）

测试条件：官方 `./scripts/resilience.sh`（Go 攻击客户端 + 14 逻辑核发压，被测容器严格限制为 **4 GiB 内存 / 1 物理核 2 逻辑核** `cpuset=0,8`，每项攻击使用全新容器，默认回环 MTU 65536，单次最长 45s；`akio` 订阅了 H1/H2C/WS/TLS，自动触发全部 **43 项**攻击）。

### 5.1 总览

| 模式 | 通过数（有效项） | `survived` | `oom-killed` | `crashed` / `hung` / `degraded` | `no-endpoint`（未计分母） |
|---|---:|---:|---:|---:|---:|
| **akio-steal** | **34 / 37 (91.9%)** | 34 | 3 | 0 / 0 / 0 | 6 |
| **akio-evloop** | **34 / 37 (91.9%)** | 34 | 3 | 0 / 0 / 0 | 6 |
| **akio-uring** | **33 / 37 (89.2%)** | 33 | 4 | 0 / 0 / 0 | 6 |

- 全程 **零 `crashed`、零 `hung`、零 `degraded`**；所有通过项均在 0.0s–0.4s 内保持或恢复响应。
- 6 项 `no-endpoint`（`decompression-bomb`、`decomp-codec-bypass`、`hashdos`、`json-nesting-bomb`、`multipart-flood`、`json-bignum`）源于性能测试条目 `akio-entry-main.rs` 未暴露 POST body / multipart / JSON 解析攻击端点，非框架崩溃。

### 5.2 全部 43 项攻击明细（含峰值内存、服务端 CPU 与探活失败率）

> 容器 CPU 上限 2 逻辑核（满载 `200%`），内存上限 `4096 MiB`。`LiveFail` = 攻击期间每秒探活失败比例；`Rec` = 攻击停止后恢复响应耗时。

| # | 攻击项 | 类别 | 资源 | akio-steal (`判定 · 峰值Mem · CPU · LiveFail · Rec`) | akio-evloop (`判定 · 峰值Mem · CPU · LiveFail · Rec`) | akio-uring (`判定 · 峰值Mem · CPU · LiveFail · Rec`) |
|---:|---|---|---|---|---|---|
| 1 | `slow-body` | H1 | mem | survived · 199M · 26% · 0% · 0.0s | survived · 228M · 26% · 0% · 0.0s | survived · 195M · 27% · 0% · 0.0s |
| 2 | `slow-headers` | H1 | conn | survived · 235M · 14% · 0% · 0.0s | survived · 230M · 13% · 0% · 0.0s | survived · 381M · 14% · 0% · 0.0s |
| 3 | **`slow-read`** | H1 | mem | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 33% · — |
| 4 | `huge-chunk` | H1 | mem | survived · 210M · 26% · 0% · 0.0s | survived · 179M · 24% · 0% · 0.0s | survived · 223M · 27% · 0% · 0.0s |
| 5 | `tiny-chunk-flood` | H1 | cpu | survived · 1238M · 49% · 4% · 0.0s | survived · 1326M · 47% · 4% · 0.0s | survived · 2362M · 172% · 0% · 0.0s |
| 6 | `chunk-extension-flood` | H1 | cpu | survived · 240M · 54% · 0% · 0.0s | survived · 311M · 68% · 0% · 0.0s | survived · 212M · 48% · 0% · 0.0s |
| 7 | `chunk-size-overflow` | H1 | cpu | survived · 153M · 25% · 0% · 0.0s | survived · 161M · 25% · 0% · 0.0s | survived · 192M · 27% · 0% · 0.0s |
| 8 | `content-length-prealloc` | H1 | mem | survived · 152M · 25% · 0% · 0.0s | survived · 176M · 25% · 0% · 0.0s | survived · 134M · 25% · 0% · 0.0s |
| 9 | `large-upload` | H1 | mem | survived · 356M · 72% · 0% · 0.0s | survived · 352M · 61% · 0% · 0.0s | survived · 888M · 50% · 0% · 0.0s |
| 10 | `expect-100-continue` | H1 | mem | survived · 158M · 25% · 0% · 0.0s | survived · 188M · 25% · 0% · 0.0s | survived · 137M · 26% · 0% · 0.0s |
| 11 | `keepalive-hoard` | H1 | conn | survived · 222M · 13% · 0% · 0.0s | survived · 193M · 13% · 0% · 0.0s | survived · 224M · 8% · 0% · 0.0s |
| 12 | `header-bomb` | H1 | mem | survived · 199M · 56% · 0% · 0.0s | survived · 529M · 70% · 0% · 0.0s | survived · 1010M · 73% · 0% · 0.0s |
| 13 | `header-count-flood` | H1 | mem | survived · 571M · 45% · 0% · 0.0s | survived · 376M · 49% · 0% · 0.0s | survived · 907M · 59% · 0% · 0.0s |
| 14 | `duplicate-header-merge` | H1 | cpu | survived · 689M · 41% · 0% · 0.0s | survived · 555M · 39% · 0% · 0.0s | survived · 881M · 98% · 0% · 0.0s |
| 15 | `pipelining-flood` | H1 | mem | survived · **3350M** · 151% · 0% · 0.0s | survived · **3453M** · 138% · 0% · 0.0s | survived · **2833M** · 66% · 9% · 0.0s |
| 16 | `trailer-flood` | H1 | mem | survived · 262M · 10% · 0% · 0.0s | survived · 198M · 10% · 0% · 0.0s | survived · 207M · 9% · 0% · 0.0s |
| 17 | `decompression-bomb` | H1 | mem | no-endpoint | no-endpoint | no-endpoint |
| 18 | `decomp-codec-bypass` | H1 | mem | no-endpoint | no-endpoint | no-endpoint |
| 19 | `hashdos` | H1 | cpu | no-endpoint | no-endpoint | no-endpoint |
| 20 | `json-nesting-bomb` | H1 | cpu | no-endpoint | no-endpoint | no-endpoint |
| 21 | `multipart-flood` | H1 | mem | no-endpoint | no-endpoint | no-endpoint |
| 22 | `redos-headers` | H1 | cpu | survived · 669M · 195% · 6% · 0.0s | survived · 679M · 195% · 10% · 0.0s | survived · 734M · 197% · 0% · 0.0s |
| 23 | `qvalue-cpu-bomb` | H1 | cpu | survived · 553M · 196% · 6% · 0.0s | survived · 550M · 198% · 0% · 0.0s | survived · 603M · 196% · 0% · 0.0s |
| 24 | `cookie-flood` | H1 | mem | survived · 424M · 195% · 6% · 0.0s | survived · 423M · 195% · 0% · 0.0s | survived · 472M · 197% · 0% · 0.0s |
| 25 | `percent-decode-quadratic` | H1 | cpu | survived · 420M · 196% · 15% · 0.0s | survived · 422M · 196% · 3% · 0.0s | survived · 473M · 197% · 0% · 0.1s |
| 26 | `range-bomb` | H1 | mem | survived · 400M · 196% · 10% · 0.0s | survived · 448M · 199% · 0% · 0.0s | survived · 514M · 196% · 0% · 0.0s |
| 27 | `json-bignum` | H1 | cpu | no-endpoint | no-endpoint | no-endpoint |
| 28 | `abort-storm` | H1/T/2 | fd | survived · 41M · 194% · 0% · 0.0s | survived · 32M · 194% · 0% · 0.0s | survived · 39M · 194% · 0% · 0.0s |
| 29 | `fd-exhaustion` | H1 | fd | survived · 33M · 1% · 67% · 0.0s | survived · 32M · 1% · 67% · 0.0s | survived · 36M · 1% · 67% · 0.0s |
| 30 | `continuation-flood` | H2 | mem | survived · 195M · 77% · 0% · 0.0s | survived · 628M · 98% · 0% · 0.0s | survived · **1959M** · 109% · 0% · 0.0s |
| 31 | `hpack-bomb` | H2 | mem | survived · 300M · 76% · 0% · 0.0s | survived · 384M · 83% · 0% · 0.0s | survived · **1906M** · 97% · 0% · 0.0s |
| 32 | `rapid-reset` | H2 | cpu | survived · 125M · 124% · 0% · 0.0s | survived · 91M · 140% · 0% · 0.0s | survived · 67M · 157% · 0% · 0.0s |
| 33 | `madeyoureset` | H2 | cpu | survived · 64M · 127% · 0% · 0.0s | survived · 118M · 144% · 0% · 0.0s | survived · 88M · 162% · 0% · 0.0s |
| 34 | `settings-flood` | H2 | cpu | survived · 114M · 191% · 0% · 0.0s | survived · 73M · 177% · 0% · 0.0s | survived · 74M · 198% · 0% · 0.0s |
| 35 | `ping-flood` | H2 | cpu | survived · 862M · 191% · 0% · 0.0s | survived · 852M · 184% · 0% · 0.0s | survived · 102M · 198% · 0% · 0.0s |
| 36 | `empty-frame-flood` | H2 | cpu | survived · 82M · 197% · 0% · 0.0s | survived · 87M · 198% · 0% · 0.0s | survived · 101M · 198% · 0% · 0.0s |
| 37 | **`window-stall`** | H2 | mem | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 67% · — |
| 38 | `ws-giant-frame` | WS | mem | survived · 221M · 62% · 0% · 0.0s | survived · 264M · 65% · 0% · 0.0s | survived · 176M · 61% · 0% · 0.0s |
| 39 | **`ws-fragment-bomb`** | WS | mem | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 50% · — | **oom-killed** · 4096M · — · 50% · — |
| 40 | **`ws-deflate-bomb`** | WS | mem | survived · 1130M · 132% · 33% · 0.0s | survived · 913M · 135% · 33% · 0.0s | **oom-killed** · 4096M · — · 0% · — |
| 41 | `ws-pong-flood` | WS | mem | survived · 187M · 198% · 0% · 0.0s | survived · 44M · 199% · 0% · 0.0s | survived · 194M · 198% · 0% · 0.0s |
| 42 | `tls-handshake-flood` | TLS | cpu | survived · 12M · 200% · 0% · 0.0s | survived · 15M · 199% · 0% · 0.1s | survived · 132M · 198% · 0% · 0.4s |
| 43 | `dheat` | TLS | cpu | survived · 6M · 9% · 0% · 0.0s | survived · 6M · 7% · 0% · 0.0s | survived · 6M · 6% · 0.0s |

### 5.3 Resilience 失败项与高内存项分析

1. **`slow-read`（3 模式均 OOM）**：20k–30k 慢读连接（~1 B/s）同时请求大响应，响应数据堆积在服务端发送队列直至打穿 4 GiB。建议检查默认 `write_timeout` / 每连接最大待发字节上限（`max_send_queue_bytes`）与慢客户端驱逐策略。
2. **`window-stall`（CVE-2019-9517，3 模式均 OOM）**：H2 客户端将连接/流窗口置为 0 并批量请求 `/json/5000`（64 流/连接），服务端持续为停滞流生成并缓冲完整响应体，缺少 H2 连接级待发缓冲上限与停滞流超时关闭。
3. **`ws-fragment-bomb`（3 模式均 OOM）**：高并发下大量连接持续发送 4 KiB 非 FIN 分片，尽管单条消息可能存在上限，但总重组内存随并发连接数线性放大，最终触发 OOM（`steal`/`evloop` 接进 ~7.6k–7.9k 连接、`uring` 接进 26.2k 连接）。
4. **`ws-deflate-bomb`（`steal`/`evloop` 存活，`uring` OOM）**：关键差异在于 `io_uring` 接收连接速度约是 epoll 的 4 倍（`established=14719` vs `3451/3476`），并发解压状态/输出缓冲叠加越过 4 GiB 线；这也说明 WS permessage-deflate 仍需更严格的并发/解压输出配额控制。
5. **存活但内存逼近上限的预警项**：
   - `pipelining-flood`：三模式峰值达 `2.83–3.45 GiB`，应限制 HTTP/1 单连接未写出响应队列深度；
   - `tiny-chunk-flood`（`uring` 2.36 GiB）、`continuation-flood`（`uring` 1.96 GiB）、`hpack-bomb`（`uring` 1.91 GiB）：同样体现 `uring` 高 accept 吞吐放大了每连接临时缓冲开销，后续可通过全局/连接级内存背压收敛。

### 5.4 优化后复测结果（2026-12-23，三模式全部 43/43 `survived`）

针对上述全部 4 项 OOM 根因与 6 项 `POST /parse` 缺失完成修复并复测后，三模式全部达到 **43/43 `survived`（100%，0 OOM、0 `degraded`、0 `no-endpoint`）**：

| 模式 | 优化前 | 优化后 | `slow-read` | `window-stall` | `ws-fragment-bomb` | `ws-deflate-bomb` | 6 项 `/parse` 攻击 |
|---|---|---|---|---|---|---|---|
| `akio-steal` | 34/37（3 OOM） | **43/43 `survived`** | 2579.4 MiB | **101.1 MiB** | **536.3 MiB** | **533.0 MiB** | 242–843 MiB（0% fail） |
| `akio-evloop` | 34/37（3 OOM） | **43/43 `survived`** | 2492.8 MiB | **165.4 MiB** | **597.3 MiB** | **574.2 MiB** | 323–885 MiB（0% fail） |
| `akio-uring` | 33/37（4 OOM） | **43/43 `survived`** | 2551.2 MiB | **173.5 MiB** | **1228.6 MiB** | **1652.4 MiB** | 599–1169 MiB（0% fail） |

完整 43 项逐项 CPU/MEM/Fail% 明细与根因分析见同目录 `resilience-report.md` 及 `raw/resilience-v2/akio-{steal,evloop,uring}.json`。

---

## 6. 文件清单

- `raw/rows.json`：3 轮 × 9 框架全部最佳单次实测原始记录。
- `raw/results-r{1,2,3}/`、`raw/results-median/`、`raw/composite-{r1,r2,r3,median}.json`、`raw/points-median.json`：HttpArena 官方格式结果与打分输出。
- `raw/tables.md`：全量逐项明细表（含吞吐、± 波动、p50/p99、CPU%、内存峰值及 akio 三模式对比）。
- `delta.md`：本次相对 12-02 的完整变化对比。
- `raw/logs.tar.gz`：3 轮全部 27 份原始 `benchmark.sh` 日志。
- `raw/resilience/akio-{steal,evloop,uring}.json`、`raw/resilience-v2/akio-{steal,evloop,uring}.json`、`raw/resilience-logs.tar.gz` 与 `resilience-report.md`：官方 `/resilience` 优化前后完整 JSON、日志与 43/43 对比报告。
- `tools/`：本次复测与 Resilience 的构建、驱动、解析脚本及 3 份 Dockerfile、`akio-entry-main.rs`。
