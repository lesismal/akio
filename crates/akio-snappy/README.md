# akio-snappy

[中文](README.zh-CN.md)

Snappy for [`akio`](https://github.com/lesismal/akio), in pure safe Rust
(`#![forbid(unsafe_code)]`) without dependencies. It is the `snappy` codec of Kafka's record
batches (xerial's framing, and raw Snappy when reading) and of Pulsar's payloads (raw). It is an
internal crate (docs/api-stability.md).

- `compress(data)` / `decompress(data, limit)`: Snappy's raw format.
  - The compressor follows the reference library.
  - The decoder checks the header's length against `limit` before it allocates anything.
- `compress_xerial(data)`: xerial's framing, as snappy-java and Kafka's Java client write it, in
  32 KiB blocks.
- `decompress_any(data, limit)`: raw or xerial-framed data, told apart by the framing's magic.
- `decompressed_len(data)` and `max_compressed_len(n)`.

```rust
use akio_snappy::{compress_xerial, decompress_any};

let data = b"the quick brown fox ".repeat(100);
let framed = compress_xerial(&data);
assert_eq!(decompress_any(&framed, data.len()).unwrap(), data);
```

Snappy's own framing format (`sNaPpY` with CRC-32C) is not implemented. Design: ADR-202.
