# HttpArena `/resilience` 抗压优化报告（akio 三模式 43/43 全通过）

- **测试主机**：`gpu51`（AMD Ryzen 9 9950X / 64 GiB RAM / RTX 5090 / Ubuntu Linux）
- **测试套件**：官方 HttpArena `3433ebf3e` `./scripts/resilience.sh`（共 43 项攻击，容器限额 `mem=4g`, `cpuset=0,8` [2 vCPU], 攻击端 `1-7,9-15`, `conns=32768`, `duration=45s`）
- **覆盖模式**：`akio-steal`（`work-stealing` / epoll）、`akio-evloop`（`event-loops` / epoll）、`akio-uring`（`event-loops` / `io_uring`）

## 1. 总览对比（优化前 vs 优化后）

| 模式 | 调度 / 后端 | 优化前结果 | 优化后结果 | 最高内存峰值（优化后） | 结论 |
|---|---|---|---|---|---|
| `akio-steal` | work-stealing / epoll | 34/37 通过（3 OOM + 6 `no-endpoint`） | **43/43 `survived`（100%）** | 3359.3 MiB (`pipelining-flood`) | **全部通过** |
| `akio-evloop` | event-loops / epoll | 34/37 通过（3 OOM + 6 `no-endpoint`） | **43/43 `survived`（100%）** | 3328.7 MiB (`pipelining-flood`) | **全部通过** |
| `akio-uring` | event-loops / io_uring | 33/37 通过（4 OOM + 6 `no-endpoint`） | **43/43 `survived`（100%）** | 2966.8 MiB (`pipelining-flood`) | **全部通过** |

## 2. 核心修复清单与效果

1. **`slow-read`（32,768 连接慢读 300 KiB 静态文件 OOM）**：
   - **根因**：`akio_http::files::Files` 内存缓存命中后按连接执行 `.to_vec()` 全量拷贝，32,768 连接同时挂起导致 ~9 GiB 内存放大。
   - **修复**：在 `akio-core` 新增 `#[doc(hidden)] Part::Shared(SharedBuf)`，将 `Files` 内存缓存改为 `akio_buf::SharedBuf` 并在 HTTP/1.1、HTTP/2、HTTP/3 路径零拷贝共享引用，32,768 连接仅共享一份 300 KiB 缓冲。
   - **效果**：三模式全部从 `oom-killed (4096 MiB)` 降至 **2493–2579 MiB**（主要为 32,768 条 TCP 连接的内核 socket buffer），`0.0%` liveness 失败，仅消耗 `0.09–0.10` CPU core。
2. **`window-stall`（HTTP/2 CVE-2019-9517 零窗口流爆发 OOM）**：
   - **根因**：攻击端发送 `INITIAL_WINDOW_SIZE=0` 后在 32,768 条连接上各开 64 条流拉取 `/json/5000`，旧有单连接 `32 MiB` 上限允许全局挂起 >10 GiB。
   - **修复**：在 `akio-http/src/h2.rs` 仅针对滞留慢路径加入进程级全局滞留预算 `GLOBAL_H2_STALLED_BYTES`（`128 MiB`）与零窗口单连接挂起上限（`64 KiB`），超限时立即发送 `GOAWAY(ENHANCE_YOUR_CALM)` 并清空流；无滞留正常快路径零开销。
   - **效果**：三模式全部从 `oom-killed (4096 MiB)` 降至 **101–174 MiB**（降幅 **96%+**），`0.0%` liveness 失败。
3. **`ws-fragment-bomb` 与 `ws-deflate-bomb`（WebSocket 分片/解压炸弹 OOM）**：
   - **根因**：未完成分片消息缺少分片数与进程级总缓冲上限；`permessage-deflate` 在握手时即急切分配 `Inflater`/`Deflater` 且 `inflate` 预分配过大，在 `io_uring` 高并发 accept（~15k 连接）下触发 OOM。
   - **修复**：在 `akio-ws` 中将 `Inflater`/`Deflater` 改为惰性分配、收敛 `inflate` 初始预分配至 `64 KiB`、限制单消息最大分片数 `4096` 并新增未完成分片/解压组装的进程级总内存上限 `128 MiB`（正常整帧快路径零开销）。
   - **效果**：`ws-fragment-bomb` 从 `oom-killed` 降至 **536 / 597 / 1229 MiB**（`0.0%` fail）；`ws-deflate-bomb` 在 `uring` 从 `oom-killed` 降至 **1652 MiB**（`0.0%` fail），在 `steal`/`evloop` 分别从 `1130/913 MiB` 降至 **533 / 574 MiB**。
4. **6 项 `POST /parse` 解析器攻击（消除全部 `no-endpoint`）**：
   - **实现**：在 `akio-entry-main.rs` 新增流式 `POST /parse`（`akio_http::Streaming` + 32 并发许可信号量 + `4 MiB` 请求体上限 + `detach_to_pool` 逻辑线程池执行），使用 `akio_deflate::decompress` 有界解压 `gzip`/`deflate`、`serde_json` 解析 JSON、SipHash `HashMap` 解析 `x-www-form-urlencoded`、零拷贝有界扫描 `multipart/form-data`。
   - **效果**：`decompression-bomb`、`decomp-codec-bypass`、`hashdos`、`json-nesting-bomb`、`multipart-flood`、`json-bignum` 三模式共 18 次全部 `survived`，**`0.0%` liveness 失败**，峰值内存 **242–1169 MiB**。

## 3. 重点修复项前后对比明细（Verdict / Peak Mem / Server CPU）

| 攻击项 | `akio-steal`（前 → 后） | `akio-evloop`（前 → 后） | `akio-uring`（前 → 后） |
|---|---|---|---|
| `slow-read` | oom-killed (4096M) → **survived** (2579.4M, 0.09c) | oom-killed (4096M) → **survived** (2492.8M, 0.09c) | oom-killed (4096M) → **survived** (2551.2M, 0.10c) |
| `window-stall` | oom-killed (4096M) → **survived** (101.1M, 0.23c) | oom-killed (4096M) → **survived** (165.4M, 0.29c) | oom-killed (4096M) → **survived** (173.5M, 0.26c) |
| `ws-fragment-bomb` | oom-killed (4096M) → **survived** (536.3M, 1.32c) | oom-killed (4096M) → **survived** (597.3M, 0.94c) | oom-killed (4096M) → **survived** (1228.6M, 1.71c) |
| `ws-deflate-bomb` | survived (1130M) → **survived** (533.0M, 1.36c) | survived (913M) → **survived** (574.2M, 1.31c) | oom-killed (4096M) → **survived** (1652.4M, 0.87c) |
| `decompression-bomb` | no-endpoint → **survived** (277.9M, 0.92c) | no-endpoint → **survived** (358.5M, 0.84c) | no-endpoint → **survived** (966.2M, 0.92c) |
| `decomp-codec-bypass` | no-endpoint → **survived** (328.0M, 0.78c) | no-endpoint → **survived** (376.1M, 0.75c) | no-endpoint → **survived** (599.0M, 0.56c) |
| `hashdos` | no-endpoint → **survived** (310.7M, 1.99c) | no-endpoint → **survived** (350.1M, 1.95c) | no-endpoint → **survived** (1044.4M, 1.97c) |
| `json-nesting-bomb` | no-endpoint → **survived** (842.8M, 1.99c) | no-endpoint → **survived** (885.2M, 1.95c) | no-endpoint → **survived** (1009.8M, 1.95c) |
| `multipart-flood` | no-endpoint → **survived** (302.3M, 0.85c) | no-endpoint → **survived** (323.1M, 0.75c) | no-endpoint → **survived** (864.6M, 0.68c) |
| `json-bignum` | no-endpoint → **survived** (242.3M, 1.96c) | no-endpoint → **survived** (330.3M, 1.96c) | no-endpoint → **survived** (1169.3M, 1.93c) |

## 4. 全量 43 项攻击完整结果（优化后：含 CPU、内存峰值、存活失败率）

> 注：每个容器限额 `2 vCPU`（`cpuset=0,8`）、`4096 MiB`（cgroup v2 `memory.peak`）。所有 43 × 3 = **129 项测试均判定 `survived`**。

| # | 攻击名称 | `akio-steal` 内存 / CPU / Fail% | `akio-evloop` 内存 / CPU / Fail% | `akio-uring` 内存 / CPU / Fail% |
|---:|---|---|---|---|
| 1 | `slow-body` | 150.9 MiB / 0.16c / 0.0% | 205.5 MiB / 0.25c / 0.0% | 201.9 MiB / 0.27c / 0.0% |
| 2 | `slow-headers` | 234.4 MiB / 0.14c / 0.0% | 225.7 MiB / 0.13c / 0.0% | 378.1 MiB / 0.14c / 0.0% |
| 3 | `slow-read` | 2579.4 MiB / 0.09c / 0.0% | 2492.8 MiB / 0.09c / 0.0% | 2551.2 MiB / 0.10c / 0.0% |
| 4 | `huge-chunk` | 174.8 MiB / 0.17c / 0.0% | 145.4 MiB / 0.25c / 0.0% | 231.2 MiB / 0.28c / 0.0% |
| 5 | `tiny-chunk-flood` | 1081.5 MiB / 0.54c / 4.5% | 1301.7 MiB / 0.43c / 2.3% | 2237.7 MiB / 0.75c / 3.7% |
| 6 | `chunk-extension-flood` | 312.4 MiB / 0.69c / 0.0% | 288.5 MiB / 0.67c / 0.0% | 342.0 MiB / 0.68c / 0.0% |
| 7 | `chunk-size-overflow` | 178.4 MiB / 0.26c / 0.0% | 175.3 MiB / 0.25c / 0.0% | 224.5 MiB / 0.27c / 0.0% |
| 8 | `content-length-prealloc` | 195.9 MiB / 0.27c / 0.0% | 185.4 MiB / 0.26c / 0.0% | 237.2 MiB / 0.28c / 0.0% |
| 9 | `large-upload` | 237.6 MiB / 0.73c / 0.0% | 588.9 MiB / 0.80c / 0.0% | 596.1 MiB / 0.58c / 0.0% |
| 10 | `expect-100-continue` | 156.8 MiB / 0.25c / 0.0% | 145.5 MiB / 0.25c / 0.0% | 121.8 MiB / 0.25c / 0.0% |
| 11 | `keepalive-hoard` | 209.6 MiB / 0.05c / 0.0% | 217.2 MiB / 0.13c / 0.0% | 206.4 MiB / 0.06c / 0.0% |
| 12 | `header-bomb` | 604.9 MiB / 0.68c / 0.0% | 1052.7 MiB / 0.78c / 0.0% | 1087.7 MiB / 0.67c / 0.0% |
| 13 | `header-count-flood` | 426.6 MiB / 0.45c / 0.0% | 435.2 MiB / 0.49c / 0.0% | 672.0 MiB / 0.54c / 0.0% |
| 14 | `duplicate-header-merge` | 570.5 MiB / 0.38c / 0.0% | 739.7 MiB / 0.80c / 0.0% | 691.4 MiB / 0.39c / 0.0% |
| 15 | `pipelining-flood` | 3359.3 MiB / 0.79c / 5.9% | 3328.7 MiB / 0.80c / 5.6% | 2966.8 MiB / 0.72c / 5.0% |
| 16 | `trailer-flood` | 219.9 MiB / 0.11c / 0.0% | 214.2 MiB / 0.09c / 0.0% | 225.2 MiB / 0.08c / 0.0% |
| 17 | `decompression-bomb` | 277.9 MiB / 0.92c / 0.0% | 358.5 MiB / 0.84c / 0.0% | 966.2 MiB / 0.92c / 0.0% |
| 18 | `decomp-codec-bypass` | 328.0 MiB / 0.78c / 0.0% | 376.1 MiB / 0.75c / 0.0% | 599.0 MiB / 0.56c / 0.0% |
| 19 | `hashdos` | 310.7 MiB / 1.99c / 0.0% | 350.1 MiB / 1.95c / 0.0% | 1044.4 MiB / 1.97c / 0.0% |
| 20 | `json-nesting-bomb` | 842.8 MiB / 1.99c / 0.0% | 885.2 MiB / 1.95c / 0.0% | 1009.8 MiB / 1.95c / 0.0% |
| 21 | `multipart-flood` | 302.3 MiB / 0.85c / 0.0% | 323.1 MiB / 0.75c / 0.0% | 864.6 MiB / 0.68c / 0.0% |
| 22 | `redos-headers` | 675.1 MiB / 1.96c / 6.5% | 678.5 MiB / 1.95c / 6.2% | 727.9 MiB / 1.97c / 0.0% |
| 23 | `qvalue-cpu-bomb` | 558.6 MiB / 1.96c / 3.1% | 549.7 MiB / 1.99c / 0.0% | 602.3 MiB / 1.97c / 0.0% |
| 24 | `cookie-flood` | 430.7 MiB / 1.99c / 0.0% | 411.6 MiB / 1.95c / 6.5% | 473.6 MiB / 1.97c / 0.0% |
| 25 | `percent-decode-quadratic` | 389.2 MiB / 1.96c / 11.1% | 402.7 MiB / 1.96c / 14.8% | 465.6 MiB / 1.97c / 0.0% |
| 26 | `range-bomb` | 435.7 MiB / 1.96c / 10.0% | 426.6 MiB / 1.96c / 6.7% | 488.4 MiB / 1.96c / 0.0% |
| 27 | `json-bignum` | 242.3 MiB / 1.96c / 0.0% | 330.3 MiB / 1.96c / 0.0% | 1169.3 MiB / 1.93c / 0.0% |
| 28 | `abort-storm` | 28.2 MiB / 1.94c / 0.0% | 29.2 MiB / 1.94c / 0.0% | 39.0 MiB / 1.94c / 0.0% |
| 29 | `fd-exhaustion` | 31.0 MiB / 0.01c / 66.7% | 30.5 MiB / 0.01c / 77.8% | 48.4 MiB / 0.01c / 66.7% |
| 30 | `continuation-flood` | 258.6 MiB / 0.73c / 0.0% | 418.0 MiB / 0.93c / 0.0% | 2872.0 MiB / 1.28c / 0.0% |
| 31 | `hpack-bomb` | 478.6 MiB / 0.61c / 0.0% | 520.0 MiB / 1.00c / 0.0% | 1832.4 MiB / 0.94c / 0.0% |
| 32 | `rapid-reset` | 76.0 MiB / 1.26c / 0.0% | 99.8 MiB / 1.42c / 0.0% | 123.6 MiB / 1.63c / 0.0% |
| 33 | `madeyoureset` | 107.3 MiB / 1.27c / 0.0% | 82.6 MiB / 1.43c / 0.0% | 129.2 MiB / 1.63c / 0.0% |
| 34 | `settings-flood` | 94.9 MiB / 1.87c / 0.0% | 113.4 MiB / 1.98c / 0.0% | 107.1 MiB / 1.80c / 0.0% |
| 35 | `ping-flood` | 145.3 MiB / 1.98c / 0.0% | 74.2 MiB / 1.98c / 0.0% | 1322.4 MiB / 1.81c / 0.0% |
| 36 | `empty-frame-flood` | 61.4 MiB / 1.98c / 0.0% | 80.4 MiB / 1.98c / 0.0% | 92.2 MiB / 1.96c / 0.0% |
| 37 | `window-stall` | 101.1 MiB / 0.23c / 0.0% | 165.4 MiB / 0.29c / 0.0% | 173.5 MiB / 0.26c / 0.0% |
| 38 | `ws-giant-frame` | 241.5 MiB / 0.64c / 0.0% | 258.3 MiB / 0.63c / 0.0% | 286.9 MiB / 0.67c / 0.0% |
| 39 | `ws-fragment-bomb` | 536.3 MiB / 1.32c / 0.0% | 597.3 MiB / 0.94c / 0.0% | 1228.6 MiB / 1.71c / 0.0% |
| 40 | `ws-deflate-bomb` | 533.0 MiB / 1.36c / 37.5% | 574.2 MiB / 1.31c / 22.2% | 1652.4 MiB / 0.87c / 0.0% |
| 41 | `ws-pong-flood` | 181.6 MiB / 1.98c / 0.0% | 164.1 MiB / 1.98c / 0.0% | 118.8 MiB / 1.98c / 0.0% |
| 42 | `tls-handshake-flood` | 14.7 MiB / 1.99c / 0.0% | 14.5 MiB / 1.99c / 0.0% | 137.5 MiB / 1.98c / 0.0% |
| 43 | `dheat` | 5.4 MiB / 0.09c / 0.0% | 5.9 MiB / 0.07c / 0.0% | 6.4 MiB / 0.07c / 0.0% |

## 5. 原始数据路径

- 优化前 JSON：`raw/resilience/akio-{steal,evloop,uring}.json`
- 优化后 JSON：`raw/resilience-v2/akio-{steal,evloop,uring}.json`
- 入口代码：`tools/akio-entry-main.rs`
