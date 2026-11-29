//! xerial's framing (snappy-java's `SnappyOutputStream`, which Kafka's Java client writes): a
//! magic, two big-endian version words, then raw Snappy blocks each after its big-endian
//! length.

use crate::Error;
use crate::raw;

/// The framing's magic: `0x82`, `SNAPPY`, `0`.
pub(crate) const MAGIC: [u8; 8] = [0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0];
/// Version 1, compatible with version 1.
const VERSIONS: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 1];
/// The block size snappy-java writes by default.
const BLOCK: usize = 32 << 10;

/// `data` in xerial's framing, as Kafka's Java client writes Snappy batches: 32 KiB blocks,
/// each compressed apart.
///
/// ```
/// let data = b"kafka kafka kafka kafka kafka kafka kafka".repeat(1000);
/// let framed = akio_snappy::compress_xerial(&data);
/// assert_eq!(&framed[..8], b"\x82SNAPPY\0");
/// assert_eq!(akio_snappy::decompress_any(&framed, data.len()).unwrap(), data);
/// ```
#[must_use]
pub fn compress_xerial(data: &[u8]) -> Vec<u8> {
    let blocks = data.len().div_ceil(BLOCK);
    let mut out = Vec::with_capacity(16 + blocks * (4 + raw::max_compressed_len(BLOCK)));
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSIONS);
    let mut table = vec![0u16; 1 << 14];
    for chunk in data.chunks(BLOCK) {
        let at = out.len();
        out.extend_from_slice(&[0; 4]);
        raw::compress_into(chunk, &mut out, &mut table);
        #[allow(clippy::cast_possible_truncation)]
        let n = (out.len() - at - 4) as u32;
        out[at..at + 4].copy_from_slice(&n.to_be_bytes());
    }
    out
}

/// The content of Snappy `data`, raw or in xerial's framing (told apart by the framing's
/// magic, as Kafka's clients do), refused with [`Error::TooLarge`] past `limit` bytes: each
/// block's length is checked against what is left of the limit before it is decoded.
///
/// A framed stream must hold its 16-byte header and whole blocks ([`Error::BadFraming`]
/// otherwise); the version words are not checked, as snappy-java does not check them either.
///
/// ```
/// use akio_snappy::{compress, compress_xerial, decompress_any};
///
/// let data = b"either way".repeat(10);
/// assert_eq!(decompress_any(&compress(&data), 100).unwrap(), data);
/// assert_eq!(decompress_any(&compress_xerial(&data), 100).unwrap(), data);
/// ```
pub fn decompress_any(data: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    if !data.starts_with(&MAGIC) {
        return raw::decompress(data, limit);
    }
    let mut src = data.get(16..).ok_or(Error::BadFraming)?;
    let mut out = Vec::new();
    while !src.is_empty() {
        let len = src.get(..4).ok_or(Error::BadFraming)?;
        let n = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let block = src
            .get(4..)
            .and_then(|s| s.get(..n))
            .ok_or(Error::BadFraming)?;
        raw::decompress_into(block, &mut out, limit)?;
        src = &src[4 + n..];
    }
    Ok(out)
}
