# ADR-225：HTTP/1 头部解析：字节类扫描移入 akio-buf，x86_64 上用 SSE2/AVX2，字段名与头部文本一遍完成

[English](225-http1-head-scans.md) | 简体中文

状态：已采纳（2026-12-02）。DEV-PLAN 中“HTTP/1 头部解析器、HPACK”一行的头部解析器部分。

## 背景

`akio_ws::http1`（akio-http 的 HTTP/1 服务端与客户端所用的头部解析器）解析完整头部的耗时是
httparse 的 1.05–1.12 倍（gpu51，`tools/codec-bench`）。它位于 HTTP/1.1 的热路径上：h1-user-path
在 baseline 场景下测得 akio 每个请求比 aegon 多约 900 个用户态周期。对 codec bench 的剖析显示，字段
循环本身与 httparse 的开销相当（各约 22%），多出的时间在别处：

- 对整个头部的 `str::from_utf8`（5.3%），用于 akio-http 使用的 `text` 视图；
- `split_fields`（4.2%）：第一遍已找到每行的边界后，再用第二遍把每个 `name: value` 行切开；
- 扫描在安全的 SWAR 中一次处理 8 字节，而 httparse 在 x86_64 上使用 SSE4.2/AVX2。

`akio-ws` 是 `#![forbid(unsafe_code)]`，向量代码不能放在那里。

## 决定

1. **新模块 `akio_buf::scan`**（`#[doc(hidden)]`，供 akio-ws 使用）承载字节类扫描：`visible_end`
   （请求目标：`0x21..=0x7e`）、`value_end`（字段值：除 HTAB 以外的控制字节或 DEL 之外的一切）、
   `find_lf`，以及把 token 或请求目标作为 `&str` 返回的 `tchar_str` 与 `visible_str`，和在头部为
   ASCII 时把它作为 `&str` 返回的 `text`。结果是精确的：每条路径返回同一个下标。
2. **x86_64**：一段的前两个 16 字节块用 SSE2（属于 x86_64 基线，无需检测），内联执行。大多数段
   （字段值、请求目标）在这里就结束。超过 32 字节仍未结束、且剩余至少 64 字节的段调用 AVX2 循环，
   由 `is_x86_feature_detected!`（std 会缓存结果）选择。比较借助 `min_epu8`/`max_epu8` 做无符号
   比较，因此每个分类器只需几条指令，SSE2 之外什么都不需要；没有用到 SSE4.2 的 `pcmpistri`。
3. **aarch64 及其他平台**：与之前一样用 SWAR，在 `u64` 中一次 8 字节，安全代码。曾写过 NEON 版本，
   在这些段（10–40 字节）上测得更慢：把 128 位比较结果变成字节下标（`shrn` + `ctz`）比按字测试更贵。
   Miri 也运行 SWAR 路径。
4. **一遍完成。** `fields()` 在扫描时直接存下每个 `Header { name, value }`，`split_fields` 被删除。
   方法与字段名由 token 扫描直接得到 `&str`（对刚按 tchar 表检查过、全为 ASCII 的字节调用
   `from_utf8_unchecked`），请求目标由可见字符扫描得到。整个头部的 `text` 只在调用方需要时才构造
   （`parse_request_inner(.., want_text)`），先做 ASCII 检查（x86_64 上 `is_ascii` 前面有向量前缀
   检查），不是 ASCII 时才回退到 `from_utf8`。

语法不变：按 httparse 的理解实现 RFC 9112。

## 影响

gpu51（Ryzen 7 7800X3D）上经 `quiet.sh` 做同次运行 A/B，`tools/codec-bench`，两个构建交替各三轮，
CPU 2，比值相对同一进程中的 httparse：

| 头部（CPU 2，ns） | `main` | 本 ADR | httparse |
|---|---:|---:|---:|
| 请求，1 个头字段 | 62.4，1.07–1.08× | 54.7，0.93–0.97× | 58.0 |
| 请求，类浏览器，11 个头字段 | 180.4，1.06–1.08× | 143.0，0.86–0.87× | 166.6 |
| 响应，7 个头字段 | 127.1，1.09–1.13× | 109.8，0.96–0.97× | 113.8 |
| 类浏览器请求分 16 字节读入（续解析） | 1,778，0.45–0.46× | 1,766，0.46× | 3,866（重新解析） |

更早的一次同次运行中 x86_64 也用 SWAR（决定 3 的路径），结果为 0.92–0.95×、0.90–0.91× 和 0.94×：
短头部略快，类浏览器请求较慢，而后者是常见形态，所以 x86_64 保留向量路径。

macOS（Apple M 系列，aarch64，SWAR 加一遍完成的改动）上：1 个头字段 0.92–0.96×，类浏览器请求
0.84×，响应 0.70×。

gpu51 上的 HttpArena（`scripts/benchmark.sh`，分别由 `main` 与本分支构建的事件循环条目，两轮且顺序
互换，经 `quiet.sh`，取每次运行的最好值）：

| 场景 | `main` | 本 ADR | 变化 |
|---|---:|---:|---:|
| baseline | 1,262,893 / 1,267,774 请求/秒 | 1,272,264 / 1,277,316 请求/秒 | +0.7–0.8% |
| pipelined | 8,393,763 / 8,426,976 请求/秒 | 8,568,883 / 8,583,196 请求/秒 | +1.9–2.1% |

baseline 提升较小，因为那里头部解析只占每个请求开销的一小部分（每个请求一次读、一次写）；pipelined
每次读要解析许多个头部。

- `unsafe` 在 akio-buf 中多了一个经审查的模块 `scan`（SSE2/AVX2 intrinsic，以及两处对刚确认为 ASCII
  的字节调用的 `from_utf8_unchecked`）。`docs/unsafe-review.md` 已列出；`tools/unsafe-inventory.py --check`
  通过。akio-ws 仍为 `#![forbid(unsafe_code)]`。
- 测试：
  - `akio_buf::scan`：在不超过 100 字节的缓冲区（长度落在 16、32、64 两侧，使 SSE2、AVX2 和逐字节路径
    都会运行）的每个位置放入每个字节值，从多个起点出发，三种扫描都与逐字节参考实现比较；两个终止字节
    放在每一对位置上；token、请求目标与 `text` 与其定义比较；tchar 表与 RFC 9110 的列表比较。
  - `akio-ws/tests/http1_httparse.rs`，与 httparse（仅为开发依赖）的差分测试：200,000 个随机请求与响应
    （合法的、含任意字节的、仅 LF 或单独 CR 的行尾、开头的空行、在随机位置截断），以及一组边界头部及其
    每一种截断。完整的头部总是解析出相同的方法、路径、版本、状态码、原因短语和字段，或被两者同时拒绝。
    唯一的差别是尚未完整到达的非法头部何时被拒绝：请求目标中出现类外字节时 akio 立即拒绝，httparse
    等待更多数据；不完整的 `HTTP/2` 版本 httparse 提前拒绝，akio 等待完整版本。两者都会拒绝完整头部。
  - 四个 HTTP/1 模糊测试目标（`http1_request`、`http1_server`、`http1_client`、`http1_chunked`），
    各运行五分钟：共 940 万次，没有发现问题。

## 考虑过的其他方案

- **像 httparse 那样用 SSE4.2 的 `pcmpistri` 按区间匹配。** 它的延迟高于 `min`/`max` 比较加
  movemask，而这里的字节类最多两个区间。
- **从第一个字节就用 AVX2。** 在短头部上测得更慢：特性检测和调用 `#[target_feature]` 函数（它不能
  内联进基线代码）的开销，在 10–30 字节的段上超过了收益。
- **aarch64 上用 NEON。** 测量后放弃（决定 3）。
- **用 `-C target-cpu` 编译 akio 以内联 AVX2。** 库不能要求用户这样做。
