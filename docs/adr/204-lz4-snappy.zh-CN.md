# ADR-204：LZ4 与 Snappy 编解码

[English](204-lz4-snappy.md) | 简体中文

状态：已采纳（2026-11-30）。akit 的 A330。

## 背景

Kafka 的记录批次在属性里写明四种编解码之一：gzip、snappy、lz4、zstd。无论自家的生产者选了哪种，
客户端都必须能读全部四种；fit 的 Kafka sink 默认就用 `lz4`。

- Kafka 的 LZ4 是 LZ4 帧格式：头部带 xxHash32 校验，块可以相互独立，也可以链接，块校验和内容校验
  都是可选的。
- Kafka 的 Snappy 用 xerial 的分帧写出，即 snappy-java 的 `SnappyOutputStream`：先是魔数和两个
  版本字，然后是一个个原始块，每块前面是它的长度。读取方也接受不带分帧的原始 Snappy。
- Pulsar 压缩载荷时用原始 LZ4 块、原始 Snappy、zlib 或 zstd。

akio 已经有 DEFLATE、zstd 和 Brotli，但没有 LZ4，也没有 Snappy。

## 决定

新增两个内部 crate，与 akio-deflate、akio-zstd 一样用安全 Rust 编写（`#![forbid(unsafe_code)]`），
没有依赖。

**`akio-lz4`**
- `compress_frame(data)`：写法与 Kafka 的 Java 客户端相同。块彼此独立，每块最多 64 KiB，只带头部
  校验；压不小的块原样存储。
- `decompress_frame(data, limit)`：能读 `lz4(1)` 写出的任何帧：
  - 64 KiB 到 4 MiB 的块，独立或链接都可以。
  - 内容大小、块校验和内容校验，出现时都会检查。
  - 连续的多个帧，以及帧之间可跳过的帧。
  - 帧声明的内容大小超过 `limit` 时，不解码直接拒绝。每个块写出前，都要对照上限和该帧的块大小
    检查一遍。
  - 以下情况会被拒绝：
    - 需要字典的帧。
    - 旧格式（`lz4 -l`）。
    - 空输入。
    - 独立块里引用到本块之前的匹配。
- `compress_block(data)`、`compress_block_bound(n)`、`decompress_block(data, out_len_limit)`：
  单个原始块，即 Pulsar 用的形式。
- `xxh32(data, seed)`。

压缩器用的是 LZ4 的快速算法：按 4 字节的哈希做贪心查找，每连续落空 64 次就把步长加大一些。
没有高压缩模式。

**`akio-snappy`**
- `compress(data)`、`decompress(data, limit)`、`decompressed_len(data)`、
  `max_compressed_len(n)`：原始格式。
  - 压缩器照参考实现的做法：每 64 KiB 为一个片段，各自独立压缩；找不到匹配的时间越长，跳得越快。
  - 解码器先拿头部声明的长度与 `limit` 比较，然后才分配内存；输出长度与声明不符时报错。
- `compress_xerial(data)`：按 32 KiB 分块，与 snappy-java 的默认值相同。
- `decompress_any(data, limit)`：输入可以是原始格式，也可以带 xerial 分帧，靠分帧的魔数区分，
  与 Kafka 客户端的做法一致。
  - 分帧时，每个块都对照上限的剩余量检查。
  - 分帧数据必须有完整的 16 字节头部，块也必须完整；版本字不检查。

Snappy 自己的分帧格式（带 CRC-32C 校验的 `sNaPpY` 流）没有实现，因为 Kafka 和 Pulsar 都不用它。

**测试**
- `lz4(1)` v1.11.1 用各种块选项写出的帧；其中 HC 帧的第一个块，也单独当作原始块来读。
- klauspost/compress v1.20.3 写出的流：`snappy.Encode`，以及按 snappy-java 分帧写出的
  `xerial.Encode`。其中几个小样本与我们的输出逐字节相同。
- Snappy 格式说明里的每种元素编码，都手工构造了用例。
- 装有 `lz4` 命令行工具时，双向互通测试。
- 往返测试；截断、位翻转和压缩炸弹。

**模糊测试目标**
- `lz4_frame`、`lz4_block`、`lz4_roundtrip`，以 `lz4_flex` 作差分参考。
- `snappy_decompress`、`snappy_roundtrip`，以 `snap` 作差分参考。
- 它们的种子语料由单元测试回放。

## 后果

- akit 的 Kafka 客户端能读写 Kafka 的全部四种编解码，Pulsar 客户端能读写 LZ4 和 Snappy 载荷，
  不需要 C 库，也不增加依赖。
- 压缩器没有与 liblz4 或参考 Snappy 做过基准对比。在测试文本上：
  - 帧的大小在 `lz4 -1` 的 3% 以内。
  - 原始 Snappy 在 klauspost 的 9% 以内（klauspost 的编码器比参考实现搜索得更充分）。
- 两个 crate 都是内部 crate（见 docs/api-stability.md）。akit 直接使用它们，与它使用 akio-zstd
  的方式相同。
