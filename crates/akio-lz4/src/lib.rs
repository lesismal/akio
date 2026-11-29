#![forbid(unsafe_code)]
//! LZ4 in pure, safe Rust, without dependencies: the `lz4` codec of Kafka's record batches
//! (the frame format) and of Pulsar's payloads (a raw block).
//!
//! - [`compress_frame`] / [`decompress_frame`]: the LZ4 frame format (magic 0x184D2204). The
//!   writer emits what Kafka's Java client writes: independent blocks of at most 64 KiB, the
//!   header checksum only. The reader takes any frame `lz4(1)` writes: block sizes of 64 KiB
//!   to 4 MiB, independent or linked blocks, a content size and block and content checksums
//!   (all checked when present), several frames in a row and skippable frames between them,
//!   under an output limit that bounds what it allocates.
//! - [`compress_block`] / [`decompress_block`]: one raw block, without a frame.
//! - [`xxh32`]: xxHash32, the hash behind the frame format's checksums.
//!
//! ```
//! use akio_lz4::{Error, compress_frame, decompress_frame};
//!
//! let data = b"the quick brown fox jumps over the lazy dog; ".repeat(100);
//! let frame = compress_frame(&data);
//! assert!(frame.len() < data.len() / 10);
//! assert_eq!(decompress_frame(&frame, data.len()).unwrap(), data);
//! // One byte less than the content is refused.
//! assert_eq!(decompress_frame(&frame, data.len() - 1), Err(Error::TooLarge));
//! ```
//!
//! The compressor is LZ4's fast one (`LZ4_compress_default`'s greedy search on a hash of four
//! bytes); there is no high-compression mode.
#![warn(clippy::unwrap_used)]

mod block;
mod frame;
mod xxh32;

#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzzing;

pub use block::{compress_block, compress_block_bound, decompress_block};
pub use frame::{compress_frame, decompress_frame};
pub use xxh32::xxh32;

/// Why LZ4 data could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The data ends inside a frame, a block or a sequence (or is empty).
    Truncated,
    /// The content is larger than the caller's limit.
    TooLarge,
    /// Not an LZ4 frame (nor a skippable one); the legacy format is not read either.
    BadMagic,
    /// The frame descriptor has an unknown version, a reserved bit set or a block size the
    /// format does not define.
    BadDescriptor,
    /// The frame names a dictionary, which this decoder does not take.
    DictionaryRequired,
    /// The frame descriptor's checksum does not match.
    HeaderChecksum,
    /// A block is larger than the frame's block size, or decodes to more than it.
    BadBlockSize,
    /// A block's checksum does not match.
    BlockChecksum,
    /// The content's checksum does not match.
    ContentChecksum,
    /// The content's size differs from the size the frame announced.
    ContentSize,
    /// A match refers to before the start of its history (or has offset 0).
    BadOffset,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "lz4: truncated data",
            Self::TooLarge => "lz4: content larger than the limit",
            Self::BadMagic => "lz4: not an LZ4 frame",
            Self::BadDescriptor => "lz4: bad frame descriptor",
            Self::DictionaryRequired => "lz4: frame needs a dictionary",
            Self::HeaderChecksum => "lz4: frame header checksum mismatch",
            Self::BadBlockSize => "lz4: block larger than the frame's block size",
            Self::BlockChecksum => "lz4: block checksum mismatch",
            Self::ContentChecksum => "lz4: content checksum mismatch",
            Self::ContentSize => "lz4: content size mismatch",
            Self::BadOffset => "lz4: match offset out of range",
        })
    }
}

impl std::error::Error for Error {}
