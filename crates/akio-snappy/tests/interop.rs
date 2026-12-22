//! Streams written by klauspost/compress v1.20.3 (`snappy.Encode`, and `xerial.Encode`, which
//! writes snappy-java's framing) in `tests/data`, the element encodings of Snappy's format
//! description, round trips, and hostile input (truncation, bit flips, bombs).

use akio_snappy::{
    Error, compress, compress_xerial, decompress, decompress_any, decompressed_len,
    max_compressed_len,
};

/// The input of the vectors: 2000 text lines, then 3000 bytes of an LCG (as akio-lz4's).
fn input() -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..2000 {
        out.extend_from_slice(
            format!(
                "line {i}: the quick brown fox {} jumps over {} lazy dogs\n",
                i * 7 % 13,
                i % 97
            )
            .as_bytes(),
        );
    }
    let mut x = 1u32;
    for _ in 0..3000 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.push((x >> 24) as u8);
    }
    assert_eq!(out.len(), 116_141);
    out
}

fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .expect("test vector")
}

#[test]
fn klauspost_streams() {
    let want = input();
    let raw = data("raw.snappy");
    assert_eq!(decompressed_len(&raw), Ok(want.len()));
    assert_eq!(decompress(&raw, want.len()).unwrap(), want);
    assert_eq!(decompress(&raw, want.len() - 1), Err(Error::TooLarge));
    assert_eq!(decompress_any(&raw, want.len()).unwrap(), want);
    let framed = data("xerial.snappy");
    assert_eq!(decompress_any(&framed, want.len()).unwrap(), want);
    assert_eq!(
        decompress_any(&framed, want.len() - 1),
        Err(Error::TooLarge)
    );
    // The framing is not raw Snappy.
    assert!(decompress(&framed, 1 << 20).is_err());
}

#[test]
fn small_streams_match_byte_for_byte() {
    // What klauspost (and snappy-java, for the framing) write for these.
    assert_eq!(compress(b"hello"), data("hello.snappy"));
    assert_eq!(compress_xerial(b"hello"), data("hello.xerial"));
    assert_eq!(compress_xerial(b""), data("empty.xerial"));
    assert_eq!(decompress_any(&data("hello.xerial"), 5).unwrap(), b"hello");
    assert_eq!(decompress_any(&data("empty.xerial"), 0).unwrap(), b"");
    assert_eq!(compress(b""), [0]);
    assert_eq!(decompress(&[0], 0).unwrap(), b"");
}

#[test]
fn format_description_elements() {
    // Each element kind of the format description (section 2.1 and 2.2), by hand:
    // a literal with its length in the tag ...
    assert_eq!(
        decompress(&[3, 0b10 << 2, b'a', b'b', b'c'], 3).unwrap(),
        b"abc"
    );
    // ... with one extra length byte (tag 60) ...
    let mut s = vec![70, 60 << 2, 69];
    s.extend_from_slice(&[b'z'; 70]);
    assert_eq!(decompress(&s, 70).unwrap(), [b'z'; 70]);
    // ... with two (tag 61);
    let mut s = vec![0x90, 0x03, 61 << 2, 0x8F, 0x01];
    s.extend_from_slice(&[b'y'; 400]);
    assert_eq!(decompress(&s, 400).unwrap(), [b'y'; 400]);
    // a copy with a 1-byte offset (lengths 4..=11, offsets < 2048), overlapping its output;
    assert_eq!(
        decompress(&[10, 0b01 << 2, b'a', b'b', (6 - 4) << 2 | 1, 2], 10).unwrap_err(),
        Error::SizeMismatch
    );
    assert_eq!(
        decompress(&[8, 0b01 << 2, b'a', b'b', (6 - 4) << 2 | 1, 2], 8).unwrap(),
        b"abababab"
    );
    // a copy with a 2-byte offset (lengths 1..=64);
    assert_eq!(
        decompress(&[4, 0b01 << 2, b'a', b'b', (2 - 1) << 2 | 2, 2, 0], 4).unwrap(),
        b"abab"
    );
    // a copy with a 4-byte offset.
    assert_eq!(
        decompress(
            &[5, 0b10 << 2, b'a', b'b', b'c', (2 - 1) << 2 | 3, 3, 0, 0, 0],
            5
        )
        .unwrap(),
        b"abcab"
    );
    // Offsets of 0 or before the start are refused.
    assert_eq!(
        decompress(&[4, 0, b'a', (3 - 1) << 2 | 2, 0, 0], 4),
        Err(Error::BadOffset)
    );
    assert_eq!(
        decompress(&[4, 0, b'a', (3 - 1) << 2 | 2, 2, 0], 4),
        Err(Error::BadOffset)
    );
}

#[test]
fn bombs_and_framing() {
    // A header announcing 4 GiB - 1 is refused before anything is allocated.
    assert_eq!(
        decompress(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0], 1 << 20),
        Err(Error::TooLarge)
    );
    // A stream producing less than its header says.
    assert_eq!(decompress(&[5, 0, b'a'], 5), Err(Error::SizeMismatch));
    // X-36b3a78e31: copies past the pre-zeroed frontier take the slow path; with a
    // declared uncompressed size far beyond what a small frame produces, the slow
    // path still decompresses correctly (its zero-ahead is proportional to the
    // bytes produced, not a fixed 64 KiB past them) and a cut stream still fails.
    {
        let mut frame = vec![0x80, 0x80, 0x40]; // declared size: 1 << 20
        // A 64-byte literal, then 16383 copies of 64 bytes (offset 1): exactly
        // 1 << 20 output bytes from ~82 KiB of frame; the copies past the first
        // 64 KiB of output take the slow path.
        frame.extend_from_slice(&[0xF0, 0x3F]);
        frame.extend_from_slice(&[b'a'; 64]);
        for _ in 0..16_383 {
            frame.extend_from_slice(&[0xFF, 1, 0, 0, 0]);
        }
        assert_eq!(decompress(&frame, 1 << 20).unwrap(), vec![b'a'; 1 << 20]);
        assert_eq!(
            decompress(&frame[..frame.len() - 5], 1 << 20),
            Err(Error::SizeMismatch)
        );
    }
    // Framed: a short header, a cut length, a cut block, a block that is not Snappy.
    let x = compress_xerial(b"hello hello hello");
    assert_eq!(decompress_any(&x[..12], 100), Err(Error::BadFraming));
    assert_eq!(decompress_any(&x[..18], 100), Err(Error::BadFraming));
    assert_eq!(
        decompress_any(&x[..x.len() - 1], 100),
        Err(Error::BadFraming)
    );
    let mut y = x[..16].to_vec();
    y.extend_from_slice(&[0, 0, 0, 2, 5, 0]);
    assert_eq!(decompress_any(&y, 100), Err(Error::Truncated));
    // Several framed blocks share the limit.
    let d = input();
    let x = compress_xerial(&d);
    assert_eq!(decompress_any(&x, d.len() - 1), Err(Error::TooLarge));
    // An empty block is accepted (a zero length header in it).
    let mut z = x[..16].to_vec();
    z.extend_from_slice(&[0, 0, 0, 1, 0]);
    assert_eq!(decompress_any(&z, 0).unwrap(), b"");
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn samples() -> Vec<Vec<u8>> {
    let mut r = Rng(0x5EED);
    let mut v = vec![
        Vec::new(),
        vec![0],
        b"a".repeat(16),
        b"a".repeat(17),
        vec![0; 200_000],
        input(),
        input().repeat(3),
    ];
    v.push((0..70_000).map(|_| r.next() as u8).collect());
    v.push(
        (0..150_000)
            .map(|_| b"ab"[(r.next() & 1) as usize])
            .collect(),
    );
    let mut m = Vec::new();
    while m.len() < 300_000 {
        if m.len() > 100 && r.next() % 3 == 0 {
            let off = 1 + (r.next() as usize % m.len().min(70_000));
            let len = 4 + r.next() as usize % 300;
            for _ in 0..len {
                m.push(m[m.len() - off]);
            }
        } else {
            m.push(r.next() as u8);
        }
    }
    v.push(m);
    for n in 0..40 {
        v.push((0..n).map(|_| (r.next() % 3) as u8).collect());
    }
    v
}

#[test]
fn round_trips() {
    for d in samples() {
        let c = compress(&d);
        assert!(c.len() <= max_compressed_len(d.len()));
        assert_eq!(decompress(&c, d.len()).unwrap(), d, "raw of {}", d.len());
        let x = compress_xerial(&d);
        assert_eq!(
            decompress_any(&x, d.len()).unwrap(),
            d,
            "framed of {}",
            d.len()
        );
    }
    // Within 10% of klauspost's encoder (23142 bytes raw), which searches harder than the
    // reference compressor this one follows.
    let c = compress(&input());
    assert!(c.len() < 25_500, "{}", c.len());
}

#[test]
fn hostile_streams_never_panic() {
    let mut r = Rng(7);
    for name in ["raw.snappy", "xerial.snappy"] {
        let f = data(name);
        let want = input();
        for n in (0..f.len()).step_by(89).chain(f.len() - 8..f.len()) {
            // A framed stream cut between blocks is a shorter valid one.
            if let Ok(out) = decompress_any(&f[..n], 1 << 20) {
                assert!(
                    name == "xerial.snappy" && out.len() < want.len() && want.starts_with(&out),
                    "{name} cut at {n}"
                );
            }
        }
        for _ in 0..300 {
            let mut g = f.clone();
            let i = r.next() as usize % g.len();
            g[i] ^= 1 << (r.next() % 8);
            if let Ok(out) = decompress_any(&g, 200_000) {
                assert!(out.len() <= 200_000);
            }
        }
    }
    for _ in 0..3000 {
        let n = r.next() as usize % 64;
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        if let Ok(out) = decompress_any(&b, 4096) {
            assert!(out.len() <= 4096);
        }
    }
}
