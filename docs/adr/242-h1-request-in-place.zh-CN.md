# ADR-242：HTTP/1 请求就地解析，简单响应按各部分直接编码

[English](242-h1-request-in-place.md) | 简体中文

状态：已采纳（2026-12-04）。akio-http 的 `parse`、`session`、`context` 和 `message`；HttpArena
`pipelined` 与 `baseline` 对比 viltrum 和 aegon。

## 背景

HttpArena（788dd4de，4096 连接，3 次取中位数）上 akio 的 HTTP/1.1 落后于 viltrum 和 aegon：
`pipelined` viltrum 9.32M，aegon 8.87M，akio 在 io_uring 事件循环上 8.56M，epoll 事件循环上
8.11M，work stealing 7.83M；`baseline` 差距较小（akio 在 io_uring 上 1.28M 领先，epoll 事件循环
1.12M，viltrum 1.20M）。

在服务端 CPU 上做 `perf stat`（gpu51，Zen 4 7800X3D，20 s 运行中取 5 s），每请求：

| `pipelined` | akio，epoll 事件循环 | viltrum |
|---|---:|---:|
| req/s | 8.00M | 9.21M |
| 用户态周期 | 1854 | 1253 |
| 用户态指令 | 3215 | 2804 |
| 用户态 IPC | 1.73 | 2.24 |
| 内核态周期 | 2996 | 2956 |
| 系统调用 | 约每 16 个请求一次 `recvfrom` 和一次 `sendto` | 相同 |

`baseline`：用户态周期 5596 对 3936，内核态 30.3K 对 30.1K。内核为两者做的工作相同；差距全部在
用户态，且周期差多于指令差。

对用户态热点函数（`Out::deliver`、`Session::process`、`Response::with_body`、`Headers::spare`、
`Response::encode`、头部解析器）做 `perf annotate`，发现单条 32 字节向量加载占函数样本的
30–40%：它们拷贝的是刚由若干较窄的 store 写成的聚合体（逐字段构造后再移动的 `Request`，296
字节，移入 `dispatch` 和 `Context::new`；解析器的 `Head` 经返回槽返回后再拷贝；`Context::text`
构造的 `Response`（168 字节）经 `respond`、`send` 移入发送队列；从线程局部 `Cell` 取出又放回的
`Headers`）。Zen 4 无法把这类 store 转发给更宽的 load：load 要等 store 提交。PMU 把它计为
`ls_bad_status2.stli_other`；HTTP/1 用户态路径基准（`h1_user_path`，单线程，给 session 喂流水线
请求）每请求约 180 次。Apple M 系列核心能转发这类 store，所以 macOS 上的 profile 看不出这项开销。

## 决定

在聚合体最终所在的位置构造它，只移动指针或不移动：

- **请求就地解析。** HTTP/1 解析器填写从线程备用请求取来的 `Box<Request>`（`h1_request`），
  不再按值返回 `Head` 再拷贝进新的 `Request`。session 在其中设置地址和证书，把请求体读进它的
  `body`，再把这个 box 交给 `Context::new`；context 以 `ReqCell::Boxed` 持有它。handler 结束后，
  `recycle_request` 清空它（target、字段、trailer、body、protocol、证书、absolute 形式），留作该
  线程下一个请求的备用。超过备用上限的存储会被释放：target 超过已有的 `SPARE_TARGET_MAX`，字段
  超过 `Headers::recycle` 的上限，body 超过 4 KiB。
- **简单响应按各部分直接编码。** 在没有任何东西要作用于响应的 HTTP/1 context 上（没有 filter、
  额外字段、响应时间头、span、observer、挂起的头或 body filter），`Context::text`、`bytes`，进而
  `json`，直接把状态行、`Content-Type`、`Content-Length`、`Date`、`Connection` 和 body 编码进发送
  队列（`encode_plain`），不构造 `Response`。字节与 `Response::with_body(..).encode` 写出的相同；
  `Response::encode` 现在共用同一组辅助函数。其他情况走原路径。

HTTP/2、HTTP/3、detach 和升级的请求仍用 `ReqCell::Own` / `Shared`。

### 自主决定

按任务要求，未询问用户而做出的选择；用户已确认全部四项（2026-12-04）：

- 默认开启，不加选项：线上字节完全相同，handler 看到的请求也相同（`h1_request_reuse` 检查一个
  请求的任何内容都不会出现在下一个请求中：一次读入、多次读入以及同一线程的不同连接）。
- 备用请求保留不超过 4 KiB 的 body 缓冲（`SPARE_BODY_MAX`，与响应侧上限相同），小请求体不再
  分配。
- HTTP/2 和 HTTP/3 保持不变：它们的请求来自 HPACK / QPACK 解码器并在任务间共享；HttpArena 的
  差距在 HTTP/1。
- 未继续尝试：对 `Session::process` 强制内联（在解析器和 dispatch 上加 `#[inline(always)]` 使它
  变大、宽栈加载更多，已撤回）；换用其他 `target-cpu` 构建（参赛条目与 viltrum 一样用
  `native`）；复用整个 `Context`（856 字节；不重做 ADR-237 的布局工作）。

## 影响

gpu51 上的 HttpArena，同一次运行，交替顺序跑 3 轮（req/s 均值；`main` 为本变更之前的
origin/main，即 HttpArena 条目的构建）。只有响应改动的版本记为“plain”：

| profile | 后端 | main | 本 ADR | 比值 | viltrum | 相对 viltrum，之前 → 之后 |
|---|---|---:|---:|---:|---:|---:|
| `pipelined` | epoll 事件循环 | 7.887M | 8.736M | 1.108× | 9.036M | 0.873 → 0.967 |
| `pipelined` | epoll 事件循环，仅 plain | 7.887M | 8.435M | 1.069× | | |
| `pipelined` | io_uring 事件循环 | 8.767M | 10.175M | 1.161× | | 0.970 → 1.126 |
| `pipelined` | work stealing | 7.683M | 8.510M | 1.108× | | 0.850 → 0.942 |
| `baseline` | epoll 事件循环 | 1.0715M | 1.0878M | 1.015× | 1.1374M | 0.942 → 0.956 |
| `baseline` | io_uring 事件循环 | 1.2382M | 1.2667M | 1.023× | | 1.089 → 1.114 |
| `baseline` | work stealing | 1.0205M | 1.0446M | 1.024× | | 0.897 → 0.918 |

服务端 CPU 上每请求（epoll 事件循环）：`pipelined` 用户态周期 1866 → 1403（viltrum 1269），
用户态指令 3233 → 2757（viltrum 2825），内核态周期不变（3056 → 3040）；`baseline` 用户态周期
5612 → 5087（viltrum 3868），指令 6792 → 6166。每请求系统调用数和内存（45 MiB）不变。每一对的
每一轮变化方向都相同。

`h1_user_path`（单线程，绑核，fat LTO，`target-cpu=native`，交替 3 轮）：

| | main | plain | 本 ADR |
|---|---:|---:|---:|
| 每请求 ns | 264.7 | 214.2 | 170.4 |
| 编码进发送队列（ADR-223） | 253.2 | 198.2 | 157.6 |
| 用户态周期（整次运行） | 45.5G | 36.1G | 28.6G |
| 用户态指令 | 135.8G | 120.9G | 115.0G |
| `ls_bad_status2.stli_other` | 6.52G | 3.66G | 1.26G |

转发失败去掉了六分之五；`baseline` 与 viltrum 剩余的差距（用户态周期 5087 对 3868）在应用的
`query_i64`、chunked 请求体解码器的分配，以及路由为确定 body 模式做的第二次查找，留待以后。

- 公共 API 不变。`Context::text`、`bytes` 和 `json` 发出的字节与之前相同。
- detach 的请求仍移入 `Arc`（box 被释放）；suspend 的请求随 box 一起移动，成为最终完成它的线程
  的备用请求。
- 每个线程在请求之间多保留一个 `Box<Request>` 及其备用存储。
