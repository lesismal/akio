# ADR-215：减少每个 HTTP/1.1 请求的用户态开销

[English](215-h1-user-path.md) | 简体中文

状态：已采纳（2026-12-01）。ADR-211 与 2026-11-30 HttpArena 测试的后续。

## 背景

ADR-211 之后，akio 在 HttpArena 的 HTTP/1.1 `pipelined` 项上仍落后 viltrum 约四分之一。两者的系统调用一样（每 16 个请求一次 `recvfrom`、一次 `send`），每个请求的内核开销也相当；差距在用户态：akio 每个请求的用户态周期约为 viltrum 的 2.1 倍。每个请求已不做内存分配（`pipelined_allocs.rs`），剩下的是解析、分发、编码本身的工作。

为了单独度量这部分工作，`crates/akio-http/tests/h1_user_path.rs` 在一个没有内核 socket 的连接上跑完整的 HTTP/1.1 会话（解析、路由、处理函数、编码、入队）。它像事件循环一样在每次读的前后 cork 连接，每次读到 16 个流水线请求。在 `main` 上约 257 ns/请求（Apple M 系列，release）。对这个循环采样，排在前面的开销是：

- `core::str::from_utf8`，8.5%：每个请求对短字符串调用六次（akio-ws 解析器里的方法、目标和每个字段名，再加上 akio-http 里的每个字段值）。
- `memmove`，占样本 12%：变长的小拷贝，包括字段写入 `Headers`、编码头部的每一段、`push_uint` 的数字和 `Date` 文本。
- `Request::path`，约 2%：它用 `split('?')`，而通用搜索器处理几个字节的目标开销不小；路由器每个请求都要调用它。
- `h2c_settings`，1.6%：为找 `Upgrade: h2c` 扫描每个请求的全部字段，可大多数请求根本没有 `Upgrade` 字段。
- 有序响应队列，约 3.6%：每个请求给 `ConnInner::ordered` 加两次锁，预留位置一次，填充一次，中间还有一次 `VecDeque` 的入队和出队。然而 I/O 线程上的处理函数几乎总是在返回前就作答，而且这时队列里没有等候者。

## 决定

调度方式、解析器的语法和检查、各项限制、头部注入防护和公开 API 都不变。共五处改动：

1. **每个请求头只做一次 UTF-8 校验。** 解析器本身的检查保证了方法、目标和字段名都是 ASCII，所以头部是否为 UTF-8 只取决于字段值。akio-ws 的 `fields` 现在原样记下每个字段行；头部完整后，`split_fields` 把整个头部作为文本校验一次，再从中切出字段名。字段值里有 obs-text 的头部仍像以前那样逐个校验字段名。新增的 `#[doc(hidden)]` 入口 `parse_request_text` 把这段文本交给 akio-http，akio-http 从中切出字段值，不再逐个校验。不是 UTF-8 的头部仍然回 400：只有字段值会造成这种情况。字段名仍是 `&str`，字段值仍是字节，两个 crate 都保留 `#![forbid(unsafe_code)]`。
2. **编码时拷贝更少、更多定长拷贝。** 常用状态码的整行状态行是一个静态字符串。字段名先按长度区分再比较。换行防护按字节而不是按 `char` 扫描。`Date` 按 29 字节的定长数组拷贝。`push_uint` 直接写出 100 以下的数。
3. **`Request::path` 和 `query` 用字节循环查找 `?`。**
4. **只有带 `Upgrade` 字段的请求才做 `h2c` 升级检查。** `on_head` 原本就为分帧遍历一遍字段，现在顺带记下有没有 `Upgrade`；`dispatch` 和 `may_take_over` 直接用这个标志，不再重新查找该字段。
5. **内联响应位置（akio-core）。** 队列为空时（由 `ordered_empty` 判断：有序锁的守卫在解锁时更新这个原子量），`Conn::reserve_inline_response`（`#[doc(hidden)]`）给出一个内联位置。它用哨兵序号表示，取它不用加锁。返回的 `InlineScope` 存活期间，在本线程填充这个位置就会像 `fill` 处理队首那样立即发送，不经过队列。其他任何用法都会先把它放回队列中原本的位置，包括：之后又预留了位置、在别的线程或作用域结束后填充、查询它的序号（`on_gone`）、流式响应、多段响应。无论哪次锁 `ordered` 先发生，都由它完成这一步（对 `ConnInner::inline` 做一次 CAS），此后它就是一个普通位置。akio-http 的 `dispatch` 对在 I/O 线程上运行的处理函数使用内联位置，处理函数返回时丢弃作用域。分离的响应、池上运行的处理函数（`handlers_on_logical_pool` 仍用 `reserve_response`）、流式请求体和 `Expect: 100-continue` 的顺序与以前完全一样。

   顺序为何不变：位置只在 I/O 线程上按请求顺序添加。内联位置只在队列为空时才取；之后添加的位置都要经过锁，而加锁时会先把内联位置放回队列。直接发送只发生在取得该位置的那次回调所在的线程上、并且在该回调之内，还要求从 `INLINE_OUT` 出发的 CAS 成功。CAS 成功意味着之后没有预留新位置，此前的位置也都已发出，所以不会有别的有序发送同时进行。

## 备选方案

- **字段名用 `unsafe` 的 `from_utf8_unchecked`。** 这要在解析器所在 crate 的 `forbid` 中开口子，收益却比不上一次性校验。
- **整个读缓冲区校验一次。** 流水线请求体可能是二进制，校验失败的缓冲区还得退回逐头部处理。
- **直接编码进连接队列的尾部缓冲区。** 这能省掉一次 akio-buf 往返，以及每个响应约 120 字节的一次拷贝。但响应槽得跨 crate 把写状态借给编码器（ADR-211 已有分析），留待以后。
- **把全部字段作为一整块拷进 `Headers`。** 字段名和字段值不再相邻，每个字段要多存第四个下标。这会改动所有协议共用的 `Headers` 存储，收益约 2%。

## 影响

- 测试：`names_from_text_and_not`（akio-ws）覆盖文本头部、含 obs-text 的头部和超长字段名。`status_lines_match_the_reason_phrases`（akio-http）把静态状态行与 `reason` 核对，把 `push_uint` 与 `to_string` 核对。`inline_tests`（akio-core）覆盖内联位置的各种用法：在作用域内填充、作用域后填充、从其他线程填充、排在后来的位置之前、经 `seq` 查询、流式响应、多段响应，以及 `close_after_responses`。`pipelined_allocs.rs` 仍然是每个请求 0 次分配。
- `h1_user_path.rs`（默认忽略；用 `--ignored --nocapture` 运行）：同一台机器上交替运行，约 257 → 218 ns/请求（0.85×）。
- HttpArena 实测（gpu51，3 轮交替顺序，对比 `main` 的 `5870998b`）：
  - work stealing：`pipelined` 1.043×（1.042–1.045），7.17M → 7.48M req/s；`baseline` 1.010×（0.997–1.012）。
  - event loops：`pipelined` 1.051×（1.050–1.058），7.39M → 7.77M；`baseline` 1.012×（0.999–1.012）。

  系统调用不变（每 16 个请求一次 `recvfrom`、一次 `sendto`）。akio 占服务端周期的比例从 7.12M req/s 时的 42.5% 降到 7.42M 时的 40.4%，即每个请求的用户态周期约少 9%。同样条件下 viltrum 为 9.24M，仍然领先。剩下的开销主要在 `Session::process`、`dispatch` 和 `Response::encode` 本身：搬移 `Context`（856 字节）和 `Request`（296 字节），以及把每个响应拷进队列尾部缓冲区。详见 [BENCHMARKS](../BENCHMARKS.zh-CN.md)。
