# akio-snappy

[English](README.md)

[`akio`](https://github.com/lesismal/akio) 的 Snappy 实现，用纯安全 Rust 编写
（`#![forbid(unsafe_code)]`），不依赖任何 crate。它是以下两处所用的 `snappy` 编解码：

- Kafka 记录批次：写出用 xerial 分帧，读取时也接受原始格式。
- Pulsar 载荷：原始格式。

这是内部 crate（见 docs/api-stability.md）。

- `compress(data)` / `decompress(data, limit)`：Snappy 的原始格式。压缩器照参考实现写成；解码器先拿头部
  声明的长度与 `limit` 比较，再分配内存。
- `compress_xerial(data)`：xerial 分帧，与 snappy-java 和 Kafka 的 Java 客户端写法相同，每块 32 KiB。
- `decompress_any(data, limit)`：读原始格式或 xerial 分帧，靠分帧的魔数区分。
- `decompressed_len(data)`、`max_compressed_len(n)`。

Snappy 自己的分帧格式（带 CRC-32C 的 `sNaPpY`）没有实现。设计见 ADR-204。
