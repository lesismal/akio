# akio-lz4

[English](README.md)

[`akio`](https://github.com/lesismal/akio) 的 LZ4 实现，纯安全 Rust（`#![forbid(unsafe_code)]`），
不依赖任何 crate。它是 Kafka 记录批次（帧格式）和 Pulsar 载荷（原始块）所用的 `lz4` 编解码。
这是内部 crate（见 docs/api-stability.md）。

- `compress_frame(data)`：输出一个 LZ4 帧，写法与 Kafka 的 Java 客户端相同：块彼此独立，每块
  64 KiB，只带头部校验。
- `decompress_frame(data, limit)`：解压一个或多个相连的帧（可跳过的帧也算在内），输出最多
  `limit` 字节；超出时返回 `Error::TooLarge`，用来防御解压炸弹。它能读：
  - 64 KiB 到 4 MiB 的块，独立的或链接的；
  - 内容大小，以及块校验和内容校验，出现时都会检查。

  需要字典的帧和旧格式会被拒绝。
- `compress_block(data)` / `decompress_block(data, out_len_limit)`：单个原始块，没有帧。
- `xxh32(data, seed)`：xxHash32。

压缩器是 LZ4 的快速贪心算法，没有高压缩模式。设计见 ADR-204。
