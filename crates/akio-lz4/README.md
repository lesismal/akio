# akio-lz4

[中文](README.zh-CN.md)

LZ4 for [`akio`](https://github.com/lesismal/akio), in pure safe Rust (`#![forbid(unsafe_code)]`)
without dependencies: the `lz4` codec of Kafka's record batches (the frame format) and of Pulsar's
payloads (a raw block). An internal crate (docs/api-stability.md).

- `compress_frame(data)`: one LZ4 frame, written the way Kafka's Java client writes it:
  independent 64 KiB blocks and the header checksum only.
- `decompress_frame(data, limit)`: one or more concatenated frames, skippable frames included,
  into at most `limit` bytes. Past that it returns `Error::TooLarge`, the defence against
  decompression bombs. It reads:
  - block sizes of 64 KiB to 4 MiB, independent or linked;
  - the content size and the block and content checksums, each checked when present.

  It refuses frames that need a dictionary, and the legacy format.
- `compress_block(data)` / `decompress_block(data, out_len_limit)`: one raw block, without a
  frame.
- `xxh32(data, seed)`: xxHash32.

```rust
use akio_lz4::{compress_frame, decompress_frame};

let data = b"the quick brown fox ".repeat(100);
let frame = compress_frame(&data);
assert_eq!(decompress_frame(&frame, data.len()).unwrap(), data);
```

The compressor is LZ4's fast greedy one; there is no high-compression mode. Design: ADR-204.
