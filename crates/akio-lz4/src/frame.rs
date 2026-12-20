//! The LZ4 frame format (magic 0x184D2204): a descriptor with its xxHash32 checksum, blocks and
//! an end mark; skippable frames between frames.

use crate::block::{self, Out};
use crate::{Error, xxh32};

const MAGIC: u32 = 0x184D_2204;
/// Skippable frames: magic 0x184D2A50 to 0x184D2A5F, a little-endian size, that many bytes.
const SKIPPABLE: u32 = 0x184D_2A50;
/// The block size [`compress_frame`] writes.
const BLOCK: usize = 64 << 10;
/// A block's size word: its high bit marks a block stored uncompressed.
const STORED: u32 = 1 << 31;

const FLG_VERSION: u8 = 0b0100_0000;
const FLG_INDEPENDENT: u8 = 0b0010_0000;
const FLG_BLOCK_CHECKSUM: u8 = 0b0001_0000;
const FLG_CONTENT_SIZE: u8 = 0b0000_1000;
const FLG_CONTENT_CHECKSUM: u8 = 0b0000_0100;
const FLG_RESERVED: u8 = 0b0000_0010;
const FLG_DICT_ID: u8 = 0b0000_0001;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn header_checksum(descriptor: &[u8]) -> u8 {
    #[allow(clippy::cast_possible_truncation)]
    {
        (xxh32(descriptor, 0) >> 8) as u8
    }
}

/// `data` as one LZ4 frame as Kafka's Java client writes it: independent blocks of at most
/// 64 KiB (a block that does not shrink is stored as it is), no content size and no checksum
/// but the header's.
///
/// ```
/// let data = b"one two three four five six seven eight nine ten ".repeat(50);
/// let frame = akio_lz4::compress_frame(&data);
/// assert_eq!(&frame[..4], [0x04, 0x22, 0x4D, 0x18]);
/// assert_eq!(akio_lz4::decompress_frame(&frame, data.len()).unwrap(), data);
/// ```
#[must_use]
pub fn compress_frame(data: &[u8]) -> Vec<u8> {
    let blocks = data.len().div_ceil(BLOCK);
    let mut out = Vec::with_capacity(7 + 4 + blocks * (4 + block::compress_block_bound(BLOCK)));
    out.extend_from_slice(&MAGIC.to_le_bytes());
    // Version 1, independent blocks; blocks of at most 64 KiB.
    let descriptor = [FLG_VERSION | FLG_INDEPENDENT, 0x40];
    out.extend_from_slice(&descriptor);
    out.push(header_checksum(&descriptor));
    for chunk in data.chunks(BLOCK) {
        block::compress_chunk_with(chunk, |compressed| {
            if compressed.len() < chunk.len() {
                #[allow(clippy::cast_possible_truncation)]
                out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
                out.extend_from_slice(compressed);
            } else {
                #[allow(clippy::cast_possible_truncation)]
                out.extend_from_slice(&((chunk.len() as u32) | STORED).to_le_bytes());
                out.extend_from_slice(chunk);
            }
        });
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // end mark
    out
}

/// The content of one or more concatenated LZ4 frames, skippable frames among them, refused
/// with [`Error::TooLarge`] past `limit` bytes (the decompression-bomb defence: no more than
/// that is ever allocated; a frame announcing a larger content size is refused at once).
///
/// Any block size the format defines (64 KiB to 4 MiB), independent or linked blocks, an
/// optional content size (checked) and optional block and content checksums (checked when
/// present). Frames that need a dictionary are refused ([`Error::DictionaryRequired`]); so are
/// the legacy format of `lz4 -l` and data that is not a frame ([`Error::BadMagic`]), and empty
/// input ([`Error::Truncated`]).
///
/// ```
/// use akio_lz4::{Error, compress_frame, decompress_frame};
///
/// let frame = compress_frame(&[0u8; 100_000]);
/// assert!(frame.len() < 1_000);
/// assert_eq!(decompress_frame(&frame, 100_000).unwrap().len(), 100_000);
/// assert_eq!(decompress_frame(&frame, 99_999), Err(Error::TooLarge));
/// ```
pub fn decompress_frame(data: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    if data.is_empty() {
        return Err(Error::Truncated);
    }
    let mut out = Out::new(limit);
    let mut src = data;
    while !src.is_empty() {
        src = frame(src, &mut out, limit)?;
    }
    Ok(out.finish())
}

/// Decodes the frame at the start of `src` into `out`; returns what follows it.
fn frame<'a>(src: &'a [u8], out: &mut Out, limit: usize) -> Result<&'a [u8], Error> {
    if src.len() < 4 {
        return Err(Error::Truncated);
    }
    let magic = le32(src);
    if magic & 0xFFFF_FFF0 == SKIPPABLE {
        if src.len() < 8 {
            return Err(Error::Truncated);
        }
        let n = le32(&src[4..]) as usize;
        return src.get(8 + n..).ok_or(Error::Truncated);
    }
    if magic != MAGIC {
        return Err(Error::BadMagic);
    }
    let flg = *src.get(4).ok_or(Error::Truncated)?;
    let bd = *src.get(5).ok_or(Error::Truncated)?;
    if flg & 0b1100_0000 != FLG_VERSION || flg & FLG_RESERVED != 0 || bd & 0b1000_1111 != 0 {
        return Err(Error::BadDescriptor);
    }
    let max_id = bd >> 4;
    if max_id < 4 {
        return Err(Error::BadDescriptor);
    }
    let block_max = 1usize << (8 + 2 * max_id);
    if flg & FLG_DICT_ID != 0 {
        return Err(Error::DictionaryRequired);
    }
    let desc_len = if flg & FLG_CONTENT_SIZE != 0 { 10 } else { 2 };
    let descriptor = src.get(4..4 + desc_len).ok_or(Error::Truncated)?;
    let hc = *src.get(4 + desc_len).ok_or(Error::Truncated)?;
    if header_checksum(descriptor) != hc {
        return Err(Error::HeaderChecksum);
    }
    let start = out.pos;
    let room = limit - start;
    let content_size = if flg & FLG_CONTENT_SIZE == 0 {
        None
    } else {
        let mut a = [0u8; 8];
        a.copy_from_slice(&descriptor[2..10]);
        let n = u64::from_le_bytes(a);
        if n > room as u64 {
            return Err(Error::TooLarge);
        }
        #[allow(clippy::cast_possible_truncation)]
        Some(n as usize)
    };
    let linked = flg & FLG_INDEPENDENT == 0;
    let block_checksum = flg & FLG_BLOCK_CHECKSUM != 0;
    let mut src = &src[4 + desc_len + 1..];
    let hint = content_size
        .map_or_else(
            || src.len().min(room),
            |n| n.min(src.len().saturating_mul(4).max(4096)),
        )
        .min(room)
        .min(block::INITIAL_RESERVE_CAP);
    out.reserve_hint(hint);
    loop {
        if src.len() < 4 {
            return Err(Error::Truncated);
        }
        let word = le32(src);
        src = &src[4..];
        if word == 0 {
            break;
        }
        let n = (word & !STORED) as usize;
        if n > block_max {
            return Err(Error::BadBlockSize);
        }
        let data = src.get(..n).ok_or(Error::Truncated)?;
        src = &src[n..];
        if block_checksum {
            if src.len() < 4 {
                return Err(Error::Truncated);
            }
            if xxh32(data, 0) != le32(src) {
                return Err(Error::BlockChecksum);
            }
            src = &src[4..];
        }
        if word & STORED != 0 {
            if n > limit - out.pos {
                return Err(Error::TooLarge);
            }
            out.write_slice(data);
            continue;
        }
        // A linked block's matches reach into the frame's blocks before it.
        let hist = if linked { start } else { out.pos };
        let block_end = out.pos.saturating_add(block_max);
        if block_end < limit {
            block::decompress_into(data, out, hist, block_end).map_err(|e| match e {
                Error::TooLarge => Error::BadBlockSize,
                e => e,
            })?;
        } else {
            block::decompress_into(data, out, hist, limit)?;
        }
    }
    if let Some(n) = content_size {
        if out.pos - start != n {
            return Err(Error::ContentSize);
        }
    }
    if flg & FLG_CONTENT_CHECKSUM != 0 {
        if src.len() < 4 {
            return Err(Error::Truncated);
        }
        if xxh32(out.written(start), 0) != le32(src) {
            return Err(Error::ContentChecksum);
        }
        src = &src[4..];
    }
    Ok(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_frame() {
        let f = compress_frame(b"");
        assert_eq!(f.len(), 4 + 3 + 4);
        assert_eq!(decompress_frame(&f, 0).unwrap(), b"");
    }

    #[test]
    fn incompressible_blocks_are_stored() {
        let mut x = 1u32;
        let data: Vec<u8> = (0..100_000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 24) as u8
            })
            .collect();
        let f = compress_frame(&data);
        assert_eq!(le32(&f[7..]), (64 << 10) | STORED);
        assert_eq!(f.len(), 7 + 4 + 65_536 + 4 + (100_000 - 65_536) + 4);
        assert_eq!(decompress_frame(&f, data.len()).unwrap(), data);
    }

    #[test]
    fn descriptor_checks() {
        let mut f = compress_frame(b"hello hello hello hello");
        f[6] ^= 1;
        assert_eq!(decompress_frame(&f, 100), Err(Error::HeaderChecksum));
        let mut f = compress_frame(b"x");
        f[4] |= FLG_RESERVED;
        assert_eq!(decompress_frame(&f, 100), Err(Error::BadDescriptor));
        let mut f = compress_frame(b"x");
        f[5] = 0x30; // 16 KiB blocks: not a size the format defines
        assert_eq!(decompress_frame(&f, 100), Err(Error::BadDescriptor));
        let mut f = compress_frame(b"x");
        f[4] = 0x80 | FLG_INDEPENDENT; // version 2
        assert_eq!(decompress_frame(&f, 100), Err(Error::BadDescriptor));
        let mut f = compress_frame(b"x");
        f[4] |= FLG_DICT_ID;
        f[6] = header_checksum(&f[4..6]);
        assert_eq!(decompress_frame(&f, 100), Err(Error::DictionaryRequired));
        assert_eq!(
            decompress_frame(&[0x02, 0x21, 0x4C, 0x18], 100),
            Err(Error::BadMagic)
        );
    }

    #[test]
    fn hostile_frame_block_exceeding_block_max_with_content_size() {
        // Frame announces `content_size = 128 KiB` with `block_max = 64 KiB`, so `Out` reserves
        // and pre-zeros past `block_end = 64 KiB`. A single compressed block whose short-token
        // matches expand past 64 KiB must fail with `Error::BadBlockSize` without panicking or
        // bypassing the block bound.
        let content_size = 128u64 << 10;
        let mut frame = Vec::new();
        frame.extend_from_slice(&MAGIC.to_le_bytes());
        let mut descriptor = [0u8; 10];
        descriptor[0] = FLG_VERSION | FLG_INDEPENDENT | FLG_CONTENT_SIZE;
        descriptor[1] = 0x40; // block_max = 64 KiB
        descriptor[2..10].copy_from_slice(&content_size.to_le_bytes());
        frame.extend_from_slice(&descriptor);
        frame.push(header_checksum(&descriptor));

        // Build one valid LZ4 block of < 64 KiB compressed bytes that expands to > 64 KiB:
        // 1) 1000 literals (triggers `Out::grow`, zeroing `1000 + 64 KiB > block_max`)
        //    + 18-byte match (offset 1, `ml = 14 + 4`).
        // 2) 3700 short-token sequences (`tok = 0x0E`: 0 literals, 18-byte match at offset 1)
        //    so the fast path in `decompress_into` crosses `block_max = 65_536`.
        // 3) 5 trailing literals.
        let mut block = Vec::new();
        block.push(0xFE); // ll = 15 (ext), ml = 14 (+ 4 = 18)
        let mut rem = 1000 - 15;
        while rem >= 255 {
            block.push(255);
            rem -= 255;
        }
        block.push(rem as u8);
        block.extend(std::iter::repeat_n(b'a', 1000));
        block.extend_from_slice(&1u16.to_le_bytes());
        for _ in 0..3700 {
            block.push(0x0E); // ll = 0, ml = 14 (+ 4 = 18)
            block.extend_from_slice(&1u16.to_le_bytes());
        }
        block.push(0x50); // 5 trailing literals
        block.extend_from_slice(b"aaaaa");
        assert!(block.len() <= BLOCK);

        #[allow(clippy::cast_possible_truncation)]
        frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block);
        frame.extend_from_slice(&0u32.to_le_bytes());

        assert_eq!(
            decompress_frame(&frame, content_size as usize),
            Err(Error::BadBlockSize)
        );
    }

    #[test]
    fn truncated_frame_with_huge_content_size_does_not_preallocate() {
        for declared in [64usize << 20, (usize::MAX / 2).min(1 << 40)] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&MAGIC.to_le_bytes());
            let mut descriptor = [0u8; 10];
            descriptor[0] = FLG_VERSION | FLG_INDEPENDENT | FLG_CONTENT_SIZE;
            descriptor[1] = 0x40; // block_max = 64 KiB
            descriptor[2..10].copy_from_slice(&(declared as u64).to_le_bytes());
            frame.extend_from_slice(&descriptor);
            frame.push(header_checksum(&descriptor));
            // Truncated right after the header (no block size word or end mark).
            assert_eq!(decompress_frame(&frame, declared), Err(Error::Truncated));
        }
    }
}
