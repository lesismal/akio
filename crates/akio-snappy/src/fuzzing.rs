//! Fuzz entry points (feature `fuzzing`; not a public API). The `fuzz/` cargo-fuzz project
//! calls them (adding a differential check against `snap` there); the unit tests below replay
//! `fuzz/corpus/<target>` on stable.

use crate::{Error, compress, compress_xerial, decompress, decompress_any};

/// Output limit of the decoding target.
pub const LIMIT: usize = 1 << 20;

/// `snappy_decompress`: arbitrary bytes, raw or framed. Never panics; a success also succeeds
/// with its exact size as the limit and fails with [`Error::TooLarge`] one byte below.
pub fn decompress_checked(data: &[u8]) -> Result<Vec<u8>, Error> {
    let r = decompress_any(data, LIMIT);
    if let Ok(out) = &r {
        assert!(
            decompress_any(data, out.len()).as_ref() == Ok(out),
            "exact limit fails"
        );
        if !out.is_empty() {
            assert_eq!(
                decompress_any(data, out.len() - 1),
                Err(Error::TooLarge),
                "limit one below"
            );
        }
    }
    r
}

/// `snappy_decompress` without the result.
pub fn decompress_input(data: &[u8]) {
    let _ = decompress_checked(data);
}

/// `snappy_roundtrip`: `data` compressed raw and framed decodes back to itself with exactly
/// its size as the limit. Returns the raw stream (for a differential check).
pub fn roundtrip_raw(data: &[u8]) -> Vec<u8> {
    let r = compress(data);
    assert!(r.len() <= crate::max_compressed_len(data.len()), "bound");
    assert!(
        decompress(&r, data.len()).as_deref() == Ok(data),
        "raw round trip"
    );
    let x = compress_xerial(data);
    assert!(
        decompress_any(&x, data.len()).as_deref() == Ok(data),
        "framed round trip"
    );
    r
}

/// `snappy_roundtrip` without the result.
pub fn roundtrip(data: &[u8]) {
    let _ = roundtrip_raw(data);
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
    fn snappy_decompress_corpus() {
        replay("snappy_decompress", super::decompress_input);
    }

    #[test]
    fn snappy_roundtrip_corpus() {
        replay("snappy_roundtrip", super::roundtrip);
    }
}
