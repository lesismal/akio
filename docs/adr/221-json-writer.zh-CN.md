# ADR-221：akio-http 中零依赖的 JSON 写出模块

[English](221-json-writer.md) | 简体中文

状态：已采纳（2026-12-01）。2026-12-01 HttpArena 报告的 EventLoops 后续第 4 项（`json-h2c`，akio-evloop
是 aegon 的 0.861）。

## 背景

`json-h2c` 通过明文 HTTP/2 发送 `GET /json/{count}?m=M`：数据集的前 `count` 项，每项带一个算出来的
`total`，每个请求都要重新序列化。在 gpu51 上用同样的负载剖析 akio 和 aegon（`h2load`，1,024 连接，每连接
32 个流，服务端 `perf`），差距不在 akio 本身：

- **akio 的采样里 JSON 占 61%**，aegon 是 42%。akio 每个请求 7.09 µs，其中 JSON 4.35 µs（entry 对
  `#[derive(Serialize)]` 结构体调用 `serde_json::to_vec`）；aegon 每个请求 5.69 µs，其中 JSON 2.38 µs
  （glaze，一个基于编译期反射写出的 C++ 库）。
- **akio 的 HTTP/2 更便宜**：约占 8% 的采样，比 aegon 的 nghttp2 少。

`serde_json` 的开销来自它的通用性：每个字段名都在运行时经过 `Serializer` 状态机转义和复制，字符串逐字节
检查是否需要转义，整数经过几层调用才到 `itoa`。HttpArena 允许调优类 entry 使用别的 JSON 库或框架特有的
写法，只要响应体是每个请求根据实时数据序列化出来的。

## 决定

`akio_http::json`：把 JSON 写进 `Vec<u8>` 的模块，没有依赖，没有 `unsafe`（akio-http 保持
`#![forbid(unsafe_code)]`）。

1. **`ToJson`**，为字符串、`bool`、各整数类型、`f32`/`f64`、`()`、`Option`、引用、`Box`、切片、数组和
   `Vec` 实现。`json::to_vec(&value)` 和 `Context::json(status, &value)`（`application/json` 响应）
   写出一个值。
2. **`json::object` 和 `json::array`** 接受一个闭包，负责花括号、方括号和逗号：`Object::field(key, &value)`；
   `field_with(key, |out| ...)` 原地写出嵌套值；`entry(name, &value)` 用于运行时的字段名（会转义）；
   `Array::push` 和 `push_with`。
3. **字段名在编译期准备好。** `json_key!("name")` 生成一个 `&'static Key`，里面是用 `concat!` 拼好的
   `"name":`，并在 `const` 中检查（需要转义的名字编译不过），所以写字段名就是一次长度在编译期已知的复制。
   `Key::new` 接受任意 `&'static str`，分段写出名字。
4. **`json_object!(Type { field, other = "name", ... })`** 为结构体生成 `ToJson` 实现，按字段依次写出，
   字段名都是准备好的。
5. **字符串每次检查 8 个字节**（在 `u64` 上做 SWAR：小于 `0x20` 的字节、`"` 和 `\`）。没有要转义字符的
   字符串整体复制。只转义 JSON 要求转义的字符，有短形式的用短形式，其余用 `\u00XX`；UTF-8 原样复制。
6. **整数每次写四位**，然后两位，查一张 200 字节的表。浮点数用标准库的最短往返形式；NaN 和无穷大写成
   `null`。
7. **小函数标记 `#[inline(always)]`。** 不加的话，字段名和字符串的复制会变成 `memmove` 调用；加了之后编译
   成固定长度的移动。

模块不提供解析：请求体继续用应用自己选的库（HttpArena entry 里读数据集仍用 `serde_json`）。fuzz 目标
`json_write` 检查写出的内容能解码回输入、整数与 `std` 一致、SWAR 检查与逐字节检查结果相同。

HttpArena entry 改为用 `json::object` / `json::array` / `json_key!` 直接从数据集写出响应，不再构造
`Processed` 结构体再调用 `serde_json::to_vec`。输出逐字节相同：A/B 之前比对了每个 `json` URI 的明文、`h2c`
和 gzip 响应。entry 源码在
`bench/results/httparena-2026-12-01/tools/akio-entry-main-adr221.rs`。

## 结果

微基准，entry 的响应，取 `json-h2c` 的七个请求（1 到 50 项）每个请求的平均时间，gpu51 单线程：
`serde_json` 4.83 µs，`sonic-rs` 约 4.5 µs，本模块 1.98 µs，专为这个响应手写的版本（字节字面量加 `itoa`）
1.85 µs。

gpu51 上的 HttpArena 同次运行 A/B：`main`（`63e80bac`，entry 用 `serde_json`）对比本改动（entry 用
`akio_http::json`），事件循环跑在 io_uring 上和工作窃取两种模式；每项取 3 次中最好的一次，3 轮轮换顺序，
一个 `quiet.sh` 窗口。比值是各轮比值的中位数。完整数字见 BENCHMARKS“JSON 写出”。

- `json-h2c`：事件循环下 1,024 连接 **1.70 倍**、4,096 连接 **1.68 倍**；工作窃取下 1.68 倍和 1.67 倍。
  约 198 万 req/s，2026-12-01 那次 aegon 是 137 万。p99 降低 40–45%。
- `json-comp`（HTTP/1.1，gzip）：事件循环下 **1.21 倍**和 1.20 倍，工作窃取下 1.20 倍和 1.19 倍。剩下的
  开销大部分是压缩。
- `json-tls`：事件循环 1.002 倍，工作窃取 1.012 倍。这一项受压测端限制；在同样的速率下，服务端 CPU 从
  589% 降到 495%（事件循环），从 694% 降到 658%（工作窃取）。

## 其他方案

- **继续用 `serde_json`。** 正确且通用，但和 aegon 的差距会保留：差距在序列化，不在协议。
- **`sonic-rs`。** SIMD 对解析有帮助；写出测得约 4.5 µs，接近 `serde_json`，而且会引入 `unsafe` 和平台
  相关代码。
- **自己实现一个 `serde::Serializer`。** 可以保留 `#[derive(Serialize)]`，但字段名仍以运行时 `&str` 经
  `Serializer` 调用传进来，这正是要去掉的开销；而且会让 akio-http 依赖 serde。
- **只在 entry 里手写。** 快，但每个写 JSON 响应的应用都得这样做一遍；这个模块让快的写法成为普通写法
  （`json_object!` 和 `Context::json`），并且只需要测试和 fuzz 一次。
