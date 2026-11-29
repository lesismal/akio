#![forbid(unsafe_code)]
//! Snappy in pure, safe Rust, without dependencies: the `snappy` codec of Kafka's record
//! batches (xerial's framing, read raw too) and of Pulsar's payloads (raw).
//!
//! - [`compress`] / [`decompress`]: Snappy's raw format (a varint length, then literals and
//!   copies), as the reference library writes it: 64 KiB fragments compressed apart, a hash
//!   of four bytes, matches skipped faster the longer none is found.
//! - [`compress_xerial`]: xerial's framing as snappy-java's `SnappyOutputStream` and Kafka's
//!   Java client write it (32 KiB blocks).
//! - [`decompress_any`]: raw or xerial-framed, told apart by the framing's magic.
//! - [`decompressed_len`]: a raw stream's length from its header.
//!
//! Decoding is bounded: a raw stream's announced length is checked against the caller's limit
//! before it is allocated, and a framed one's blocks against what is left of it.
//!
//! ```
//! use akio_snappy::{Error, compress_xerial, decompress_any};
//!
//! let data = b"the quick brown fox jumps over the lazy dog; ".repeat(100);
//! let framed = compress_xerial(&data);
//! assert!(framed.len() < data.len() / 10);
//! assert_eq!(decompress_any(&framed, data.len()).unwrap(), data);
//! assert_eq!(decompress_any(&framed, data.len() - 1), Err(Error::TooLarge));
//! ```
//!
//! Snappy's own framing format (the `sNaPpY` stream with CRC-32C checksums) is not
//! implemented: neither Kafka nor Pulsar uses it.
#![warn(clippy::unwrap_used)]

mod raw;
mod xerial;

#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzzing;

pub use raw::{compress, decompress, decompressed_len, max_compressed_len};
pub use xerial::{compress_xerial, decompress_any};

/// Why Snappy data could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The data ends inside its header or an element.
    Truncated,
    /// The content is larger than the caller's limit.
    TooLarge,
    /// The length header is longer than five bytes or above 2^32 - 1.
    BadLength,
    /// A copy refers to before the start of the content (or has offset 0).
    BadOffset,
    /// The elements produce more or less than the header's length.
    SizeMismatch,
    /// xerial's framing is cut: a short header, a block length or a block cut short.
    BadFraming,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "snappy: truncated data",
            Self::TooLarge => "snappy: content larger than the limit",
            Self::BadLength => "snappy: bad length header",
            Self::BadOffset => "snappy: copy offset out of range",
            Self::SizeMismatch => "snappy: content size differs from its header",
            Self::BadFraming => "snappy: bad xerial framing",
        })
    }
}

impl std::error::Error for Error {}
