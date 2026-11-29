//! Fuzz entry points (feature `fuzzing`; not a public API). The `fuzz/` cargo-fuzz project
//! calls them (adding a differential check against `lz4_flex` there); the unit tests below
//! replay `fuzz/corpus/<target>` on stable.

use crate::{Error, compress_block, compress_frame, decompress_block, decompress_frame};

/// Output limit of the decoding targets.
pub const LIMIT: usize = 1 << 20;

/// Checks the limit's edges for a decoder: a success also succeeds with its exact size as the
/// limit and fails with [`Error::TooLarge`] one byte below.
fn edges(data: &[u8], r: &Result<Vec<u8>, Error>, f: fn(&[u8], usize) -> Result<Vec<u8>, Error>) {
    if let Ok(out) = r {
        assert!(f(data, out.len()).as_ref() == Ok(out), "exact limit fails");
        if !out.is_empty() {
            assert_eq!(
                f(data, out.len() - 1),
                Err(Error::TooLarge),
                "limit one below"
            );
        }
    }
}

/// `lz4_frame`: arbitrary bytes as concatenated frames. Never panics; see `edges`.
pub fn decompress_frame_checked(data: &[u8]) -> Result<Vec<u8>, Error> {
    let r = decompress_frame(data, LIMIT);
    edges(data, &r, decompress_frame);
    r
}

/// `lz4_frame` without the result.
pub fn frame(data: &[u8]) {
    let _ = decompress_frame_checked(data);
}

/// `lz4_block`: arbitrary bytes as one raw block. Never panics; see `edges`.
pub fn decompress_block_checked(data: &[u8]) -> Result<Vec<u8>, Error> {
    let r = decompress_block(data, LIMIT);
    edges(data, &r, decompress_block);
    r
}

/// `lz4_block` without the result.
pub fn block(data: &[u8]) {
    let _ = decompress_block_checked(data);
}

/// `lz4_roundtrip`: `data` compressed as a frame and as a block decodes back to itself with
/// exactly its size as the limit. Returns the block (for a differential check).
pub fn roundtrip_block(data: &[u8]) -> Vec<u8> {
    let f = compress_frame(data);
    assert!(
        decompress_frame(&f, data.len()).as_deref() == Ok(data),
        "frame round trip"
    );
    let b = compress_block(data);
    assert!(
        b.len() <= crate::compress_block_bound(data.len()),
        "block bound"
    );
    assert!(
        decompress_block(&b, data.len()).as_deref() == Ok(data),
        "block round trip"
    );
    b
}

/// `lz4_roundtrip` without the result.
pub fn roundtrip(data: &[u8]) {
    let _ = roundtrip_block(data);
}

#[cfg(test)]
mod tests {
    fn replay(target: &str, f: fn(&[u8])) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus")
            .join(target);
        let mut n = 0;
        for e in std::fs::read_dir(&dir).expect("corpus directory") {
            let p = e.expect("entry").path();
            f(&std::fs::read(&p).expect("corpus file"));
            n += 1;
        }
        assert!(n > 0, "empty corpus {}", dir.display());
    }

    #[test]
    fn lz4_frame_corpus() {
        replay("lz4_frame", super::frame);
    }

    #[test]
    fn lz4_block_corpus() {
        replay("lz4_block", super::block);
    }

    #[test]
    fn lz4_roundtrip_corpus() {
        replay("lz4_roundtrip", super::roundtrip);
    }
}
